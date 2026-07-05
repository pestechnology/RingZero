"""Per-pipeline logging + traceability (explicit project requirement).

Every pipeline stage runs inside `stage(...)`, which:
  - logs entry/exit/duration/status to the console (loguru), tagged with a trace_id, and
  - appends a structured record to  evidence/<case_id>/trace.jsonl  for after-the-fact debugging.

A trace_id = one analysis run (case + job). The trace.jsonl is a complete, replayable
account of what each stage received, produced, how long it took, and any degradations —
so any run is debuggable and reproducible. This is distinct from the tamper-evident
*custody* log (that's evidence, not debug telemetry).

Usage:
    with stage("static_engine", sample=sha256):
        result = run_static(...)
        log_event("static", "extracted_iocs", count=len(result.iocs))

    @traced_stage()                      # auto-wraps a function as a stage
    def score(...): ...
"""
from __future__ import annotations

import contextvars
import functools
import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from loguru import logger

_trace_id: contextvars.ContextVar[str] = contextvars.ContextVar("trace_id", default="-")
_case_dir: contextvars.ContextVar[Path | None] = contextvars.ContextVar("case_dir", default=None)


# --- context management ---------------------------------------------------
def new_trace(case_id: str | None = None) -> str:
    tid = (case_id[:8] + "-" if case_id else "") + uuid.uuid4().hex[:8]
    _trace_id.set(tid)
    return tid


def get_trace_id() -> str:
    return _trace_id.get()


def bind_case_dir(path: str | Path | None) -> None:
    _case_dir.set(Path(path) if path else None)


# --- logging setup --------------------------------------------------------
def _patch(record: dict) -> None:
    record["extra"].setdefault("trace", _trace_id.get())


def configure_logging(level: str = "INFO") -> None:
    logger.remove()
    logger.configure(patcher=_patch)
    logger.add(
        sys.stderr,
        level=level,
        backtrace=False,
        diagnose=False,
        format=(
            "<green>{time:HH:mm:ss.SSS}</green> | <level>{level: <7}</level> | "
            "<cyan>trace={extra[trace]}</cyan> | {message}"
        ),
    )


def _append_trace(record: dict[str, Any]) -> None:
    """Write one structured record to evidence/<case_id>/trace.jsonl (best-effort)."""
    cd = _case_dir.get()
    if cd is None:
        return
    try:
        cd.mkdir(parents=True, exist_ok=True)
        record = {"ts": round(time.time(), 3), "trace": _trace_id.get(), **record}
        with (cd / "trace.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
    except Exception as exc:  # tracing must never break the pipeline
        logger.warning(f"trace write failed: {exc!r}")


def log_event(stage_name: str, event: str, **fields: Any) -> None:
    """Emit a structured, traceable event from inside a stage."""
    _append_trace({"kind": "event", "stage": stage_name, "event": event, **fields})
    logger.debug(f"[{stage_name}] {event} " + " ".join(f"{k}={v}" for k, v in fields.items()))


class stage:
    """Context manager that instruments one pipeline stage with logs + trace records."""

    def __init__(self, name: str, **fields: Any) -> None:
        self.name = name
        self.fields = fields
        self._t0 = 0.0

    def __enter__(self) -> stage:
        self._t0 = time.perf_counter()
        _append_trace({"kind": "stage.start", "stage": self.name, **self.fields})
        logger.info(f"▶ {self.name} start")
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        ms = round((time.perf_counter() - self._t0) * 1000, 1)
        status = "error" if exc_type else "ok"
        rec: dict[str, Any] = {"kind": "stage.end", "stage": self.name, "ms": ms, "status": status}
        if exc_type:
            rec["error"] = repr(exc)
        _append_trace(rec)
        logger.log("ERROR" if exc_type else "INFO", f"■ {self.name} {status} ({ms}ms)")
        return False  # never suppress exceptions


def traced_stage(name: str | None = None):
    """Decorator form of `stage`."""
    def deco(fn):
        stage_name = name or fn.__name__

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            with stage(stage_name):
                return fn(*args, **kwargs)

        return wrapper

    return deco

"""Frontend-owned runner: analyse ONE APK with the real backend static pipeline.

This does NOT modify the backend — it imports the existing pipeline modules read-only
(`app.pipeline.orchestrator.analyze`) and prints the resulting CaseResult as JSON.

Robustness (added after a packed/anti-analysis APK hung androguard):
  * loguru is SILENCED — androguard logs ~9k DEBUG lines/run at default level, which floods
    stderr (and used to leak into the UI's error text) and slows adversarial parses.
  * a WATCHDOG runs the analysis in a daemon thread; if a packed / anti-analysis sample makes
    androguard hang past the limit, we emit a clean, honest JSON result ("likely packed — route
    to dynamic") and exit, instead of being hard-killed with a stderr dump.

Usage:  python static_analyze.py <apk_path> [case_id]
Env:    BACKEND_DIR, BACKEND_ANALYSIS_TIMEOUT_S (default 90)
Output: CaseResult JSON on stdout. On failure/timeout, {"error": "...", "timeout"?: true}.
"""
from __future__ import annotations

import json
import os
import sys
import threading

DEFAULT_TIMEOUT_S = 90


def _backend_dir() -> str:
    env = os.environ.get("BACKEND_DIR")
    if env:
        return os.path.abspath(env)
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.abspath(os.path.join(here, "..", "..", "backend"))


def _silence_logging() -> None:
    """Remove all loguru sinks — androguard's DEBUG flood must not slow parsing or reach stderr."""
    try:
        from loguru import logger
        logger.remove()
    except Exception:  # noqa: BLE001
        pass


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass

    if len(sys.argv) < 2:
        sys.stdout.write(json.dumps({"error": "usage: static_analyze.py <apk_path> [case_id]"}))
        return 2
    apk_path = sys.argv[1]
    case_id = sys.argv[2] if len(sys.argv) > 2 else "CASE"
    if not os.path.isfile(apk_path):
        sys.stdout.write(json.dumps({"error": f"file not found: {apk_path}"}))
        return 2

    backend_dir = _backend_dir()
    for candidate in (
        os.path.join(backend_dir, ".venv", "Lib", "site-packages"),  # Windows
        os.path.join(backend_dir, ".venv", "lib", "site-packages"),  # POSIX-ish
    ):
        if os.path.isdir(candidate) and candidate not in sys.path:
            sys.path.insert(0, candidate)
    sys.path.insert(0, backend_dir)

    _silence_logging()

    try:
        timeout_s = float(os.environ.get("BACKEND_ANALYSIS_TIMEOUT_S", DEFAULT_TIMEOUT_S))
    except ValueError:
        timeout_s = DEFAULT_TIMEOUT_S

    holder: dict = {}

    def _work() -> None:
        try:
            from app.pipeline.orchestrator import analyze  # real pipeline, static path only

            holder["result"] = analyze(case_id, "sha256:" + os.path.basename(apk_path), apk_path=apk_path)
        except Exception as exc:  # noqa: BLE001 — captured, surfaced as a structured error
            import traceback

            holder["error"] = f"{type(exc).__name__}: {exc}"
            holder["trace"] = traceback.format_exc()

    worker = threading.Thread(target=_work, daemon=True)
    worker.start()
    worker.join(timeout=timeout_s)

    if worker.is_alive():
        # androguard is still parsing after the limit — almost always a packed / anti-analysis
        # sample. Emit a clean, honest result-shaped error and terminate the hung daemon thread.
        sys.stdout.write(
            json.dumps(
                {
                    "error": (
                        f"Static parsing exceeded {int(timeout_s)}s — this APK is likely packed or "
                        "uses anti-analysis to resist inspection. Flagged for dynamic analysis; "
                        "absence of static results is NOT a clearance."
                    ),
                    "timeout": True,
                }
            )
        )
        sys.stdout.flush()
        os._exit(0)  # hard-exit so the stuck daemon thread is reaped by the OS

    if "result" in holder:
        sys.stdout.write(holder["result"].model_dump_json())
        return 0

    # a real exception escaped analyze() (it normally degrades parse failures gracefully itself)
    if holder.get("trace"):
        sys.stderr.write(holder["trace"])
    sys.stdout.write(json.dumps({"error": holder.get("error", "unknown analysis error")}))
    return 3


if __name__ == "__main__":
    raise SystemExit(main())

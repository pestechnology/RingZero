"""API routes: upload -> analyse -> results -> report. In-process orchestrator (demo-tier).

Auth is a seeded single-analyst stub (deny-by-default + RBAC = hardened-tier). Custody events are
hash-chained (tamper-evident). Large results are stored as JSON on the Case row.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from sqlmodel import Session, select

from app.config import EVIDENCE_DIR
from app.db import engine
from app.models import Case, Custody
from app.pipeline.orchestrator import analyze
from app.report.builder import render_pdf
from app.schemas import BehaviorReport, CaseResult
from app.tracing import bind_case_dir, new_trace

router = APIRouter()
FIXTURES = Path(__file__).resolve().parent.parent.parent / "tests" / "fixtures"


def seeded_user() -> str:
    """Demo-tier auth: a single seeded analyst. Hardened-tier: real login + RBAC + case ACLs."""
    return "demo_analyst"


def _hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _append_custody(session: Session, case_id: str, actor: str, action: str, detail: str = "") -> None:
    prev = session.exec(
        select(Custody).where(Custody.case_id == case_id).order_by(Custody.seq.desc())
    ).first()
    seq = (prev.seq + 1) if prev else 1
    prev_hash = prev.event_hash if prev else ""
    ts = datetime.now(UTC).isoformat()
    payload = json.dumps({"seq": seq, "ts": ts, "actor": actor, "action": action, "detail": detail}, sort_keys=True)
    event_hash = hashlib.sha256((prev_hash + payload).encode()).hexdigest()
    session.add(Custody(case_id=case_id, seq=seq, ts=ts, actor=actor, action=action,
                        detail=detail, prev_hash=prev_hash, event_hash=event_hash))


def _next_case_id(session: Session) -> str:
    n = len(session.exec(select(Case)).all()) + 1
    return f"CID-2026-{n:04d}"


def _persist(session: Session, case_id: str, actor: str, result: CaseResult, sha256: str, provenance: dict) -> None:
    _append_custody(session, case_id, actor, "acquired", f"sha256={sha256}")
    _append_custody(session, case_id, actor, "analysed", f"priority={result.priority.value}")
    session.add(Case(case_id=case_id, package=result.package, sample_sha256=sha256,
                     priority=result.priority.value, analyst=actor, provenance=provenance,
                     result=result.model_dump(mode="json")))
    session.commit()


# --- async status plumbing (live detonation can take ~2 min → run it in the background) ------------
def _read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text()) if path.exists() else None
    except Exception:  # noqa: BLE001 — a missing/half-written status file is not an error
        return None


def _write_status(case_dir: Path, status: str, stage: str, **extra: Any) -> None:
    """Best-effort progressive status for the poll endpoint. NEVER raises (a status write must not
    break the running job)."""
    try:
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / "status.json").write_text(json.dumps({"status": status, "stage": stage, **extra}))
    except Exception:  # noqa: BLE001
        pass


def _reserve_case(session: Session, case_id: str, actor: str, sha256: str, provenance: dict) -> None:
    """Insert the case row up front (result pending) so the id is reserved and the case lists immediately;
    the background job fills in the result via `_finalize_case`."""
    _append_custody(session, case_id, actor, "acquired", f"sha256={sha256}")
    session.add(Case(case_id=case_id, sample_sha256=sha256, analyst=actor, provenance=provenance))
    session.commit()


def _finalize_case(session: Session, case_id: str, actor: str, result: CaseResult) -> None:
    """Fill the reserved row with the completed result + priority (UPDATE, not a second INSERT)."""
    c = session.exec(select(Case).where(Case.case_id == case_id)).first()
    if c is not None:
        c.package = result.package
        c.priority = result.priority.value
        c.result = result.model_dump(mode="json")
        session.add(c)
    _append_custody(session, case_id, actor, "analysed", f"priority={result.priority.value}")
    session.commit()


def _run_case_job(case_id: str, sample_id: str, apk_path: str, actor: str,
                  run_dynamic: bool, case_dir: Path) -> None:
    """Background analysis job: progressive status.json -> analyze() -> result.json + finalized DB row.

    Robust by construction: it always resolves to a TERMINAL status ("done"/"error") and never hangs or
    propagates — a crash writes status "error" with the message. `run_dynamic` sets `enable_dynamic` for
    THIS run only (no global mutation), so a live detonation happens only when the analyst asked for it."""
    new_trace(case_id)
    bind_case_dir(case_dir)
    try:
        _write_status(case_dir, "running", "static")
        result = analyze(case_id, sample_id, apk_path=apk_path, enable_dynamic=run_dynamic,
                         stage_cb=lambda name: _write_status(case_dir, "running", name))
        with Session(engine) as session:
            _finalize_case(session, case_id, actor, result)
        try:
            (case_dir / "result.json").write_text(json.dumps(result.model_dump(mode="json")))
        except Exception:  # noqa: BLE001 — the DB row is the source of truth; the file is a convenience
            pass
        _write_status(case_dir, "done", "done", priority=result.priority.value)
    except Exception as exc:  # noqa: BLE001 — always land on a terminal status, never hang
        _write_status(case_dir, "error", "error", error=str(exc))


@router.post("/cases", status_code=202)
async def create_case(
    background: BackgroundTasks,
    apk: UploadFile = File(...),
    fir_no: str = Form(""),
    seizing_officer: str = Form(""),
    purpose: str = Form(""),
    lawful_authority: str = Form(""),
    run_dynamic: bool = Form(False),
    actor: str = Depends(seeded_user),
) -> dict:
    """Accept the sample, reserve the case, and run analysis in the BACKGROUND (a live detonation can take
    ~2 min → returning synchronously would time out). Returns 202 immediately; poll `GET /cases/{id}`.

    `run_dynamic=true` triggers a LIVE dynamic detonation for THIS case; false/absent => static-only
    (unchanged behaviour, just delivered via the async status shape)."""
    data = await apk.read()
    h = _hashes(data)
    with Session(engine) as session:
        case_id = _next_case_id(session)
        cdir = EVIDENCE_DIR / case_id
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "sample.apk").write_bytes(data)
        provenance = {"fir_no": fir_no, "seizing_officer": seizing_officer, "purpose": purpose,
                      "lawful_authority": lawful_authority, "acquisition_method": "upload",
                      "run_dynamic": run_dynamic, **h}
        _reserve_case(session, case_id, actor, h["sha256"], provenance)
    _write_status(cdir, "running", "queued")
    background.add_task(_run_case_job, case_id, f"sha256:{h['sha256']}",
                        str(cdir / "sample.apk"), actor, run_dynamic, cdir)
    return {"case_id": case_id, "status": "running"}


@router.get("/cases")
def list_cases(actor: str = Depends(seeded_user)) -> list[dict]:
    with Session(engine) as session:
        return [
            {"case_id": c.case_id, "package": c.package, "priority": c.priority, "created_at": c.created_at}
            for c in session.exec(select(Case)).all()
        ]


@router.get("/cases/{case_id}")
def get_case(case_id: str, actor: str = Depends(seeded_user)) -> dict:
    """Poll a case: `{"status", "stage", "result"}` where result is the full CaseResult (or null while it
    is still running). Reads the progressive status.json + result.json written by the background job, and
    falls back to the DB row (demo-seeded / already-persisted cases have no status file)."""
    cdir = EVIDENCE_DIR / case_id
    status_data = _read_json(cdir / "status.json")
    result: dict | None = _read_json(cdir / "result.json")
    db_row: Case | None = None
    if result is None:
        with Session(engine) as session:
            db_row = session.exec(select(Case).where(Case.case_id == case_id)).first()
            if db_row is not None and db_row.result:
                result = db_row.result
    if status_data is None and result is None and db_row is None:
        raise HTTPException(status_code=404, detail="case not found")
    status = (status_data or {}).get("status") or ("done" if result is not None else "running")
    stage_name = (status_data or {}).get("stage") or ("done" if result is not None else "queued")
    return {"status": status, "stage": stage_name, "result": result}


@router.get("/cases/{case_id}/report.pdf")
def get_report(case_id: str, actor: str = Depends(seeded_user)) -> Response:
    with Session(engine) as session:
        c = session.exec(select(Case).where(Case.case_id == case_id)).first()
        if not c or not c.result:
            raise HTTPException(status_code=404, detail="case not found")
        case = CaseResult.model_validate(c.result)
        _append_custody(session, case_id, actor, "report_generated")
        session.commit()
    pdf = render_pdf(case)
    data = pdf if isinstance(pdf, (bytes, bytearray)) else Path(pdf).read_bytes()
    return Response(content=bytes(data), media_type="application/pdf")


@router.post("/demo/seed")
def seed_demo(actor: str = Depends(seeded_user)) -> dict:
    """Load the hero behavior fixture into a CRITICAL case (no APK needed) so the UI/report populate."""
    behavior = BehaviorReport.model_validate(json.loads((FIXTURES / "hero_behavior.json").read_text()))
    with Session(engine) as session:
        case_id = _next_case_id(session)
        new_trace(case_id)
        bind_case_dir(EVIDENCE_DIR / case_id)
        result = analyze(case_id, behavior.sample_id, behavior=behavior)
        _persist(session, case_id, actor, result, "demo", {"purpose": "demo"})
        return {"case_id": case_id, "priority": result.priority.value}

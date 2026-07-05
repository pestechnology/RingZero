"""API smoke: seed a demo case -> list -> get -> report PDF, end-to-end through FastAPI.

Also covers the async upload flow: `POST /cases` returns 202 + `{status:"running"}` and schedules a
background job, and `GET /cases/{id}` returns the `{status, stage, result}` poll shape. Analysis is
monkeypatched (no static/dynamic run, NO emulator) so we test the routing + status plumbing in isolation.
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app
from app.schemas import CaseResult, InvestigativePriority


def test_health():
    with TestClient(app) as client:
        body = client.get("/health").json()
        assert body["status"] == "ok"
        assert "code-only" in body["dynamic_engine"]  # live engine not executed


def test_demo_seed_get_and_report_pdf():
    with TestClient(app) as client:
        r = client.post("/api/demo/seed")
        assert r.status_code == 200
        cid = r.json()["case_id"]
        assert r.json()["priority"] == "CRITICAL"

        # it appears in the case list
        assert any(c["case_id"] == cid for c in client.get("/api/cases").json())

        # poll shape: a persisted case reads back done, with the full CaseResult under `result`
        got = client.get(f"/api/cases/{cid}").json()
        assert set(got) == {"status", "stage", "result"}
        assert got["status"] == "done"
        assert got["result"]["priority"] == "CRITICAL"
        assert got["result"]["score"]["mitre"], "MITRE must be populated end-to-end"

        # a real forensic PDF renders
        rep = client.get(f"/api/cases/{cid}/report.pdf")
        assert rep.status_code == 200
        assert rep.headers["content-type"] == "application/pdf"
        assert rep.content[:4] == b"%PDF"


def test_missing_case_404():
    with TestClient(app) as client:
        assert client.get("/api/cases/NOPE").status_code == 404


def test_create_case_is_async_and_polls_to_done(monkeypatch):
    # POST returns 202 immediately; the background job runs analyze() (faked — no emulator) and the case
    # polls through to the {status, stage, result} shape with the full CaseResult under `result`.
    def _fake_analyze(case_id, sample_id, **kw):
        assert kw.get("enable_dynamic") is False          # run_dynamic absent => static-only
        return CaseResult(case_id=case_id, sample_id=sample_id, package="com.demo.fake",
                          priority=InvestigativePriority.LOW)

    monkeypatch.setattr("app.api.routes.analyze", _fake_analyze)
    with TestClient(app) as client:
        r = client.post("/api/cases", files={"apk": ("t.apk", b"PK\x03\x04 fake apk")},
                        data={"fir_no": "FIR-1"})
        assert r.status_code == 202
        body = r.json()
        assert body["status"] == "running" and body["case_id"]
        cid = body["case_id"]

        got = client.get(f"/api/cases/{cid}").json()
        assert set(got) == {"status", "stage", "result"}
        assert got["status"] == "done" and got["stage"] == "done"
        assert got["result"]["priority"] == "LOW" and got["result"]["package"] == "com.demo.fake"
        # finalized in the DB → lists + renders a report
        assert any(c["case_id"] == cid for c in client.get("/api/cases").json())
        assert client.get(f"/api/cases/{cid}/report.pdf").status_code == 200


def test_run_dynamic_flag_threads_enable_dynamic(monkeypatch):
    # `run_dynamic=true` must set enable_dynamic=True for THIS run (no emulator: analyze is faked so the
    # capture is never actually invoked — we only assert the flag threads through).
    seen: dict = {}

    def _fake_analyze(case_id, sample_id, **kw):
        seen.update(kw)
        return CaseResult(case_id=case_id, sample_id=sample_id,
                          priority=InvestigativePriority.INCONCLUSIVE)

    monkeypatch.setattr("app.api.routes.analyze", _fake_analyze)
    with TestClient(app) as client:
        r = client.post("/api/cases", files={"apk": ("t.apk", b"x")}, data={"run_dynamic": "true"})
        assert r.status_code == 202
    assert seen.get("enable_dynamic") is True

"""Phase 0 smoke: config loads, tracing writes trace.jsonl, the app boots."""
from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.main import app
from app.tracing import bind_case_dir, log_event, new_trace, stage


def test_settings_load_and_safe_defaults():
    s = get_settings()
    # feature flags must DEFAULT to the SAFE setting in CODE (a deployment .env may enable the AI edge).
    assert Settings.model_fields["enable_dynamic"].default is False, "dynamic engine must default off"
    assert Settings.model_fields["ai_enabled"].default is False, "AI edge must default off (strictly-additive)"
    # on THIS box the live dynamic gate stays off — real malware never auto-runs on the dev host.
    assert s.enable_dynamic is False, "dynamic engine must never auto-run on the dev box"
    assert Settings.model_fields["ai_model"].default == "gpt-4o"
    assert s.ai_base_url is None  # OpenAI called directly (no gateway)


def test_tracing_writes_trace_jsonl(tmp_path):
    new_trace("case1234")
    bind_case_dir(tmp_path)
    with stage("unit_stage", sample="abc"):
        log_event("unit_stage", "did_thing", n=3)
    lines = [json.loads(x) for x in (tmp_path / "trace.jsonl").read_text().splitlines()]
    kinds = [rec["kind"] for rec in lines]
    assert "stage.start" in kinds and "stage.end" in kinds and "event" in kinds
    end = next(r for r in lines if r["kind"] == "stage.end")
    assert end["status"] == "ok" and end["ms"] >= 0
    assert all("trace" in r for r in lines)  # every record carries the trace id


def test_tracing_records_errors(tmp_path):
    bind_case_dir(tmp_path)
    new_trace()
    try:
        with stage("boom"):
            raise ValueError("kaboom")
    except ValueError:
        pass
    lines = [json.loads(x) for x in (tmp_path / "trace.jsonl").read_text().splitlines()]
    end = next(r for r in lines if r["kind"] == "stage.end")
    assert end["status"] == "error" and "kaboom" in end["error"]


def test_app_boots_and_health():
    with TestClient(app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert "code-only" in body["dynamic_engine"]  # dynamic engine not executed

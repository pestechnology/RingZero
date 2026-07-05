"""The static -> dynamic TRIGGER. The orchestrator detonates a sample ONLY when the static pre-screen
flags it AND the fail-closed `enable_dynamic` gate is set — otherwise the pipeline stays static-only
(unchanged). Downstream scoring/enrichment is stubbed so these tests isolate the trigger *decision*
(no emulator, no network).
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

# engine/ lives at the repo root (outside backend/); put it on sys.path so the lazy
# `from engine.dynamic.capture import capture_behavior` in `_run_dynamic` resolves.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from app.config import Settings  # noqa: E402
from app.pipeline import orchestrator as orch  # noqa: E402
from app.schemas import Coverage, InvestigativePriority, ScoreResult, StaticResult  # noqa: E402


def _flagged() -> StaticResult:
    return StaticResult(package="com.x", dangerous_combos=["SMS read+send (intercept & relay OTPs)"])


def _blind() -> StaticResult:
    return StaticResult(package="com.y", must_run_dynamically=True)


def _clean() -> StaticResult:
    return StaticResult(package="com.z")


# ------------------------------------------------------------ the pre-screen gate
def test_should_run_dynamic_flags_suspicious_and_blind():
    assert orch.should_run_dynamic(_flagged()) is True                          # dangerous perm combo
    assert orch.should_run_dynamic(_blind()) is True                            # packed / statically-blind
    assert orch.should_run_dynamic(StaticResult(package="p", encrypted_payloads=["assets/x 4MB"])) is True
    assert orch.should_run_dynamic(_clean()) is False
    assert orch.should_run_dynamic(None) is False


# ------------------------------------------------------------ the trigger in analyze()
def _isolate_downstream(monkeypatch):
    monkeypatch.setattr(orch.c2_scorer, "score", lambda *a, **k: ScoreResult(
        overall_priority=InvestigativePriority.INCONCLUSIVE, candidates=[],
        coverage=Coverage(adequate=False, note="t")))
    monkeypatch.setattr(orch.mitre, "map_mitre", lambda *a, **k: [])
    monkeypatch.setattr(orch, "get_enrichment_client", lambda: None)


def _spy(monkeypatch):
    calls: list = []
    monkeypatch.setattr(orch, "_run_dynamic", lambda *a, **k: calls.append(a) or None)
    return calls


def test_detonates_when_enabled_and_flagged(monkeypatch):
    _isolate_downstream(monkeypatch)
    monkeypatch.setattr(orch, "get_settings", lambda: Settings(enable_dynamic=True))
    calls = _spy(monkeypatch)
    orch.analyze("C1", "S1", apk_path="x.apk", static=_flagged())
    assert calls, "flagged + enabled must detonate"


def test_skips_when_engine_disabled(monkeypatch):
    _isolate_downstream(monkeypatch)
    monkeypatch.setattr(orch, "get_settings", lambda: Settings(enable_dynamic=False))
    calls = _spy(monkeypatch)
    orch.analyze("C1", "S1", apk_path="x.apk", static=_flagged())
    assert not calls, "gate off => never detonate (static-only, unchanged)"


def test_skips_when_pre_screen_clean(monkeypatch):
    _isolate_downstream(monkeypatch)
    monkeypatch.setattr(orch, "get_settings", lambda: Settings(enable_dynamic=True))
    calls = _spy(monkeypatch)
    orch.analyze("C1", "S1", apk_path="x.apk", static=_clean())
    assert not calls, "clean pre-screen => no detonation (coverage-efficient)"


def test_skips_when_behavior_already_supplied(monkeypatch):
    # an uploaded PCAP / a pre-run behavior short-circuits detonation.
    _isolate_downstream(monkeypatch)
    monkeypatch.setattr(orch, "get_settings", lambda: Settings(enable_dynamic=True))
    calls = _spy(monkeypatch)
    beh = SimpleNamespace(run=SimpleNamespace(degradations=[]), package="com.x")
    orch.analyze("C1", "S1", apk_path="x.apk", static=_flagged(), behavior=beh)
    assert not calls, "behavior already present => reuse it, don't re-detonate"


def test_dynamic_failure_degrades_to_static_only(monkeypatch):
    # _run_dynamic swallows engine errors and returns None -> the case is still built (static-only).
    _isolate_downstream(monkeypatch)
    monkeypatch.setattr(orch, "get_settings", lambda: Settings(enable_dynamic=True))
    monkeypatch.setattr(orch, "_run_dynamic", lambda *a, **k: None)     # engine failed -> None
    case = orch.analyze("C1", "S1", apk_path="x.apk", static=_flagged())
    assert case.behavior_present is False and case.priority is InvestigativePriority.INCONCLUSIVE


# ------------------------------------------------------------ _run_dynamic uses the PROVEN capture
def test_run_dynamic_uses_capture_behavior(monkeypatch):
    # _run_dynamic must call engine.dynamic.capture.capture_behavior (the proven `frida -f` path), NOT the
    # flaky DynamicAnalyzer.stimulate path — with package/avd/window/contain/out_dir threaded from settings.
    from app.schemas import BehaviorReport, RunMeta

    fake = BehaviorReport(schema_version="behavior.v1", sample_id="sha256:x", package="com.x", run=RunMeta())
    seen: dict = {}

    def _fake_capture(apk_path, *, package, avd, window, contain, out_dir, **kw):
        seen.update(apk_path=apk_path, package=package, avd=avd, window=window,
                    contain=contain, out_dir=out_dir)
        return fake

    monkeypatch.setattr("engine.dynamic.capture.capture_behavior", _fake_capture)
    monkeypatch.setattr(orch, "get_settings",
                        lambda: Settings(enable_dynamic=True, dynamic_avd_name="c2dev", dynamic_window_sec=45))
    got = orch._run_dynamic("CID-2026-0009", "sha256:x", "/tmp/x.apk", _flagged())

    assert got is fake                                              # the proven capture's report flows through
    assert seen["apk_path"] == "/tmp/x.apk" and seen["package"] == "com.x"
    assert seen["avd"] == "c2dev" and seen["window"] == 45 and seen["contain"] is True
    assert "CID-2026-0009" in seen["out_dir"]                       # per-case evidence dir


def test_run_dynamic_swallows_capture_failure_to_none(monkeypatch):
    # a capture crash must degrade to static-only (None), never break the case.
    def _boom(*a, **k):
        raise RuntimeError("emulator did not boot")

    monkeypatch.setattr("engine.dynamic.capture.capture_behavior", _boom)
    monkeypatch.setattr(orch, "get_settings", lambda: Settings(enable_dynamic=True))
    assert orch._run_dynamic("C1", "S1", "/tmp/x.apk", _flagged()) is None

"""Tests for the AI edge layer (``app.ai.gateway``).

The load-bearing guarantee: with AI disabled, ``narrate()`` returns ``None`` and
makes ZERO calls on the OpenAI client — the strictly-additive gate that lets us
tell a court "the AI never decided anything" and prove it. Everything here runs
offline; the client is always a mock or an injected fake, so no real gateway is
ever contacted (and ``openai`` need not even be installed).
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from app.ai import gateway
from app.ai.gateway import NARRATION_LABEL, is_enabled, narrate
from app.config import Settings
from app.schemas import (
    C2Candidate,
    CaseResult,
    Coverage,
    Endpoint,
    EvidenceLine,
    InvestigativePriority,
    ScoreResult,
    SignalHit,
)


def _settings(*, enabled: bool) -> Settings:
    # Explicit kwargs override any developer .env, keeping the tests hermetic.
    return Settings(
        ai_enabled=enabled,
        ai_model="gpt-4o",
        openai_api_key="test-key",
    )


def _completion(text: str) -> SimpleNamespace:
    """Shape-compatible stand-in for an OpenAI chat completion object."""
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=text))])


def _score_result() -> ScoreResult:
    cand = C2Candidate(
        endpoint=Endpoint(key="203.0.113.7", ip="203.0.113.7"),
        priority=InvestigativePriority.CRITICAL,
        score=92.0,
        lines_fired=[EvidenceLine.DESTINATION, EvidenceLine.PAYLOAD, EvidenceLine.BEHAVIOUR],
        signals=[SignalHit(name="suspicious_destination", line=EvidenceLine.DESTINATION)],
        why=["direct-IP with no DNS on a low-reputation host", "contacts read then sent out"],
    )
    return ScoreResult(
        overall_priority=InvestigativePriority.CRITICAL,
        candidates=[cand],
        coverage=Coverage(adequate=True, note="adequate"),
    )


# ----------------------------------------------------------------- the core gate
def test_disabled_returns_none_and_makes_zero_client_calls():
    """The spec test: AI off => None, and the client is never touched at all."""
    fake_client = MagicMock()
    out = narrate(_score_result(), settings=_settings(enabled=False), client=fake_client)
    assert out is None
    fake_client.chat.completions.create.assert_not_called()
    assert fake_client.mock_calls == []  # not one attribute access reached the client


def test_disabled_never_builds_a_client(monkeypatch):
    builder = MagicMock(name="_build_client")
    monkeypatch.setattr(gateway, "_build_client", builder)
    assert narrate("some findings", settings=_settings(enabled=False)) is None
    builder.assert_not_called()


def test_disabled_by_default_path_via_get_settings(monkeypatch):
    # No settings/client injected: narrate must resolve the (disabled) process config,
    # short-circuit, and still build nothing.
    monkeypatch.setattr(gateway, "get_settings", lambda: _settings(enabled=False))
    builder = MagicMock(name="_build_client")
    monkeypatch.setattr(gateway, "_build_client", builder)
    assert narrate("x") is None
    builder.assert_not_called()


# ----------------------------------------------------------------- enabled path
def test_enabled_narrates_via_client_and_is_labelled():
    fake_client = MagicMock()
    fake_client.chat.completions.create.return_value = _completion(
        "The app read the phone's contacts and sent them to a server it reached by raw IP."
    )
    out = narrate(_score_result(), settings=_settings(enabled=True), client=fake_client)

    assert out is not None
    assert out.startswith(NARRATION_LABEL)  # mandatory visible provenance label
    assert "raw IP" in out
    fake_client.chat.completions.create.assert_called_once()

    kwargs = fake_client.chat.completions.create.call_args.kwargs
    assert kwargs["model"] == "gpt-4o"
    roles = [m["role"] for m in kwargs["messages"]]
    assert roles == ["system", "user"]
    # The ALREADY-DECIDED priority is handed to the model as fact, not computed by it.
    assert "CRITICAL" in kwargs["messages"][1]["content"]


def test_enabled_return_is_prose_never_a_score():
    fake_client = MagicMock()
    fake_client.chat.completions.create.return_value = _completion("Plain narration.")
    out = narrate(_score_result(), settings=_settings(enabled=True), client=fake_client)
    assert isinstance(out, str)
    assert not isinstance(out, ScoreResult | CaseResult)


def test_case_result_facts_include_deterministic_summary():
    fake_client = MagicMock()
    fake_client.chat.completions.create.return_value = _completion("ok")
    case = CaseResult(
        case_id="C1",
        sample_id="S1",
        package="com.demo.loan",
        priority=InvestigativePriority.HIGH,
        plain_english="Reads contacts and beacons out.",
        score=_score_result(),
    )
    narrate(case, settings=_settings(enabled=True), client=fake_client)
    user_msg = fake_client.chat.completions.create.call_args.kwargs["messages"][1]["content"]
    assert "Reads contacts and beacons out." in user_msg
    assert "com.demo.loan" in user_msg


# ----------------------------------------------------------------- fail-closed
def test_client_error_abstains_to_none_not_raises():
    fake_client = MagicMock()
    fake_client.chat.completions.create.side_effect = RuntimeError("gateway unreachable")
    out = narrate("facts", settings=_settings(enabled=True), client=fake_client)
    assert out is None  # abstained, did not propagate the error into the pipeline


def test_empty_completion_returns_none():
    fake_client = MagicMock()
    fake_client.chat.completions.create.return_value = _completion("   ")
    assert narrate("facts", settings=_settings(enabled=True), client=fake_client) is None


# ----------------------------------------------------------------- is_enabled
def test_is_enabled_reflects_the_flag():
    assert is_enabled(_settings(enabled=True)) is True
    assert is_enabled(_settings(enabled=False)) is False


# ----------------------------------------------------------------- honesty lints
def test_module_imports_openai_lazily_and_has_no_repealed_section_string():
    src = Path(gateway.__file__).read_text(encoding="utf-8")
    # openai must NOT be a top-level import: the pipeline must run with it absent + AI off.
    for line in src.splitlines():
        assert not line.startswith(("import openai", "from openai")), "openai must be imported lazily"
    # §65B / 65B lint: the repealed section must never appear on any artefact or source.
    assert "65B" not in src

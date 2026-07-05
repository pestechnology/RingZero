"""AI EDGE layer — plain-English narration of ALREADY-DECIDED findings.

This is the ONLY place an LLM touches the pipeline, and it lives at the *edge*:
it rephrases the deterministic scorecard into calm English for an investigating
officer. It is **strictly-additive** — the score, the IOC set and the §63
worksheet are produced entirely by deterministic code and are identical whether
AI is on or off (see ``docs/ai-usage.md``).

Guarantees enforced here:
  * ``narrate()`` returns prose (``str``) or ``None`` — **never** a score,
    priority, endpoint, or classification. It cannot influence a decision.
  * When ``settings.ai_enabled`` is False it short-circuits and returns ``None``
    **before building a client or making any network call** (the additive gate),
    even if a ``client`` is injected.
  * Any client / gateway / import failure degrades to ``None`` (abstain), never
    an exception into the pipeline — consistent with the "abstain offline" stance.
  * ``openai`` is imported lazily, so the whole pipeline imports and runs with
    the package absent and AI disabled (the safe default).

The returned string is always prefixed with :data:`NARRATION_LABEL`; callers MUST
keep that label visible and MUST NOT place this text inside the §63 worksheet or
any other deterministic, score-bearing artefact.
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel

from app.config import Settings, get_settings
from app.schemas import CaseResult, ScoreResult
from app.tracing import log_event, stage

__all__ = ["NARRATION_LABEL", "is_enabled", "narrate"]

# Mandatory visible provenance label (docs/ai-usage.md §2). Every AI-written
# passage carries it so a reader always knows the prose is generated, not decided.
NARRATION_LABEL = "AI-assisted narration — generated from the findings above; verify against them."

# Cap the facts blob handed to the model so a huge scorecard can't balloon the prompt.
_MAX_FACTS_CHARS = 6000

_SYSTEM_PROMPT = (
    "You rephrase ALREADY-DECIDED Android-malware triage findings into calm, plain English "
    "for an investigating officer. Hard rules:\n"
    "1. You are NOT a decision-maker. Never compute, add, remove, or change any score, "
    "priority band, endpoint, IOC, or classification. Use ONLY the facts provided.\n"
    "2. Reproduce the investigative-priority label exactly as it is given.\n"
    "3. Present every finding as an investigative lead a human examiner must corroborate — "
    "not as proof, and not as a final conclusion about the sample.\n"
    "4. If coverage is low or the run is inconclusive, say so plainly; absence of observed "
    "behaviour is not evidence of safety.\n"
    "5. One short paragraph. No headings, no markdown, no invented specifics."
)

_USER_PREFIX = (
    "Rephrase the following already-decided triage findings into one short, plain-English "
    "paragraph for an investigating officer. Do not add, score, or reclassify anything.\n\n"
    "FINDINGS:\n"
)


def is_enabled(settings: Settings | None = None) -> bool:
    """True only when the AI edge layer is switched on — the strictly-additive gate."""
    return bool((settings or get_settings()).ai_enabled)


def narrate(
    findings: ScoreResult | CaseResult | Mapping[str, Any] | str,
    *,
    settings: Settings | None = None,
    client: Any = None,
) -> str | None:
    """Return a labelled plain-English narration of ``findings``, or ``None``.

    Strictly-additive: with AI disabled this returns ``None`` WITHOUT constructing
    a client or making any network call (even if a ``client`` is injected). It only
    ever rephrases already-decided findings; it never returns a score or decision.

    ``settings`` / ``client`` are injectable for testing and for callers that want
    to reuse one client; both default to the process configuration.
    """
    settings = settings or get_settings()
    if not is_enabled(settings) or not settings.openai_api_key:
        return None  # additive gate: AI off (or no key) => no client, no network, no narration.

    with stage("ai_narrate"):
        try:
            client = client or _build_client(settings)
            messages = _build_messages(findings)
            completion = client.chat.completions.create(model=settings.ai_model, messages=messages)
            text = _extract_text(completion)
        except Exception as exc:  # abstain — must never break the deterministic pipeline
            log_event("ai_gateway", "narration_failed", error=repr(exc))
            return None
        if not text:
            log_event("ai_gateway", "narration_empty")
            return None
        log_event("ai_gateway", "narrated", chars=len(text), model=settings.ai_model)
        return f"{NARRATION_LABEL}\n\n{text}"


# --------------------------------------------------------------------- internals
def _build_client(settings: Settings) -> Any:
    """Lazily construct the OpenAI client, called directly with ``OPENAI_API_KEY``. ``ai_base_url`` is
    an optional OpenAI-compatible override (Azure / proxy); when None the SDK uses api.openai.com.

    Imported lazily so this module — and therefore the whole pipeline — imports cleanly when ``openai``
    is not installed and AI is off (the safe default).
    """
    from openai import OpenAI  # lazy: optional edge-layer dependency

    return OpenAI(api_key=settings.openai_api_key, base_url=settings.ai_base_url)


def _build_messages(findings: Any) -> list[dict[str, str]]:
    facts = _findings_to_facts(findings)
    return [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": _USER_PREFIX + facts},
    ]


def _extract_text(completion: Any) -> str:
    try:
        return (completion.choices[0].message.content or "").strip()
    except (AttributeError, IndexError, TypeError):
        return ""


def _findings_to_facts(findings: Any) -> str:
    """Render already-decided findings into a compact, deterministic facts block.

    The model only ever *rephrases* this text; it is never asked to decide anything.
    """
    return _render_facts(findings)[:_MAX_FACTS_CHARS]


def _render_facts(findings: Any) -> str:
    if isinstance(findings, str):
        return findings.strip()
    if isinstance(findings, ScoreResult):
        return _score_facts(findings)
    if isinstance(findings, CaseResult):
        return _case_facts(findings)
    if isinstance(findings, BaseModel):
        return json.dumps(findings.model_dump(mode="json"), ensure_ascii=False, default=str)
    if isinstance(findings, Mapping):
        return json.dumps(dict(findings), ensure_ascii=False, default=str)
    return str(findings)


def _score_facts(sr: ScoreResult) -> str:
    lines = [f"Investigative priority: {sr.overall_priority.value}"]
    cov = "adequate" if sr.coverage.adequate else "low"
    suffix = f" — {sr.coverage.note}" if sr.coverage.note else ""
    lines.append(f"Run coverage: {cov}{suffix}")
    for cand in sr.candidates:
        endpoint = cand.endpoint.host or cand.endpoint.ip or cand.endpoint.key
        fired = ", ".join(sorted(ev.value for ev in cand.lines_fired)) or "none"
        channel = f" (channel: {cand.service})" if cand.service else ""
        lines.append(f"- Endpoint {endpoint}{channel}: {cand.priority.value}; evidence lines: {fired}")
        for reason in cand.why[:4]:
            lines.append(f"    - {reason}")
        if cand.evidence_degraded:
            lines.append("    - single-class, evasion-consistent")
    if sr.degradations:
        lines.append("Degradations: " + "; ".join(sr.degradations))
    lines.append(sr.benchmark_note)
    return "\n".join(lines)


def _case_facts(cr: CaseResult) -> str:
    parts = [f"Investigative priority: {cr.priority.value}"]
    if cr.package:
        parts.append(f"Package: {cr.package}")
    if cr.plain_english:
        parts.append(f"Deterministic summary: {cr.plain_english}")
    if cr.score is not None:
        parts.append(_score_facts(cr.score))
    return "\n".join(parts)

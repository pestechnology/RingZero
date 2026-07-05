"""Pipeline orchestrator — wires the deterministic stages into one CaseResult.

  static -> (pcap) -> conjunctive score -> MITRE -> plain-English -> CaseResult

Deterministic end-to-end. AI narration (if enabled) is layered ON TOP and never changes the
score/priority. Fixes the integration gap the verifier found (ScoreResult.mitre was never set).
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from app.config import EVIDENCE_DIR, get_settings
from app.pipeline import c2_scorer, mitre
from app.pipeline.enrichment import get_enrichment_client
from app.schemas import (
    BehaviorReport,
    CaseResult,
    InvestigativePriority,
    ScoreResult,
    StaticResult,
)
from app.tracing import log_event, stage


def analyze(
    case_id: str,
    sample_id: str,
    *,
    apk_path: str | None = None,
    pcap_path: str | None = None,
    behavior: BehaviorReport | None = None,
    static: StaticResult | None = None,
    package: str = "",
    enable_dynamic: bool | None = None,
    stage_cb: Callable[[str], None] | None = None,
) -> CaseResult:
    """Wire the deterministic stages into one `CaseResult`.

    `enable_dynamic` overrides the fail-closed `settings.enable_dynamic` gate for THIS run (the API sets
    it True when the analyst asked for a live detonation); None => defer to settings (default off).
    `stage_cb(name)` is an optional, best-effort progress hook ("detonating" / "scoring") for the async
    API poller — a crash in it never breaks the pipeline.
    """
    with stage("orchestrator", case=case_id):
        if static is None and apk_path:
            from app.pipeline.static_engine import analyze_apk

            static = analyze_apk(apk_path)

        # --- static -> dynamic TRIGGER: detonate the flagged sample, but ONLY when the fail-closed
        # enable_dynamic gate is set (default off => static-only, unchanged). An already-supplied
        # behavior (or an uploaded PCAP path) short-circuits it; failure degrades to static-only. ---
        dynamic_on = get_settings().enable_dynamic if enable_dynamic is None else enable_dynamic
        if behavior is None and apk_path and dynamic_on and should_run_dynamic(static):
            _emit_stage(stage_cb, "detonating")
            behavior = _run_dynamic(case_id, sample_id, apk_path, static)

        # The dynamic run emits a raw.pcap next to behavior.json. Feed it into the SAME network parse +
        # correlation path as an uploaded PCAP (the converged typed path) — this is what recovers the
        # direct-IP/no-DNS C2 when a packed sample's in-app hooks are defeated by anti-tamper.
        if pcap_path is None and behavior is not None:
            pcap_path = _behavior_pcap(behavior)

        # --- (sa2.0) optional plain-English AI summary for investigators — strictly additive, gated on
        # an OpenAI key, never feeds the score/priority; a failure just leaves ai_summary as None. ---
        if static is not None and static.ai_summary is None and get_settings().openai_api_key:
            from app.pipeline.ai_summarizer import generate_summary
            is_flagged = len(static.dangerous_combos) > 0 or any(
                i.type in {"telegram_token", "discord_webhook", "firebase"} for i in static.iocs)
            static.ai_summary = generate_summary(static, is_flagged)

        network = None
        if pcap_path:
            from app.pipeline.pcap_engine import parse_pcap

            network = parse_pcap(pcap_path)

        enrich = get_enrichment_client()  # abstains offline / without keys

        _emit_stage(stage_cb, "scoring")
        result: ScoreResult = c2_scorer.score(static, behavior, network=network, enrich=enrich)
        # --- fix: MITRE was computed nowhere; wire it in ---
        result.mitre = mitre.map_mitre(static, behavior)
        # --- honesty: surface the dynamic engine's degradations onto the result ---
        if behavior is not None:
            for d in behavior.run.degradations:
                if d not in result.degradations:
                    result.degradations.append(d)

        pkg = package or (behavior.package if behavior else "") or (static.package if static else "")
        case = CaseResult(
            case_id=case_id,
            sample_id=sample_id,
            package=pkg,
            priority=result.overall_priority,
            plain_english=summarize(result, pkg),
            static=static,
            network=network,
            score=result,
            behavior_present=behavior is not None,
            generated_at=datetime.now(UTC).isoformat(),
        )
        log_event("orchestrator", "case_built", priority=case.priority.value,
                  mitre=len(result.mitre), candidates=len(result.candidates))
        return case


def _behavior_pcap(behavior: BehaviorReport) -> str | None:
    """Path to the dynamic engine's raw.pcap (BehaviorArtifacts or a plain dict), if it's on disk."""
    art = getattr(behavior, "artifacts", None)
    pcap = getattr(art, "pcap", None) if art is not None else None
    if pcap is None and isinstance(art, dict):
        pcap = art.get("pcap")
    return pcap if pcap and Path(pcap).exists() else None


def should_run_dynamic(static: StaticResult | None) -> bool:
    """Static pre-screen gates the dynamic run — detonate the SUSPICIOUS or the statically-BLIND. Union
    of the benchmark's `static_suspicious` (dangerous permission combos) and the coverage flag
    `must_run_dynamically` (packed / loads-at-runtime / a hidden encrypted stage-2)."""
    if static is None:
        return False
    return bool(static.dangerous_combos or static.must_run_dynamically or static.encrypted_payloads)


def _emit_stage(cb: Callable[[str], None] | None, name: str) -> None:
    """Best-effort progress hook for the async API poller. A failing status callback must NEVER break
    the pipeline, so it is fully swallowed (recorded in the trace) — the run continues either way."""
    if cb is None:
        return
    try:
        cb(name)
    except Exception as exc:  # noqa: BLE001 — a status hook must never wedge the pipeline
        log_event("orchestrator", "stage_cb_failed", stage=name, error=repr(exc))


def _run_dynamic(
    case_id: str, sample_id: str, apk_path: str, static: StaticResult | None
) -> BehaviorReport | None:
    """Detonate via the PROVEN capture path, returning behavior.v1 (or None on failure -> static-only).

    Uses `engine.dynamic.capture.capture_behavior` — the exact reliable `frida -f` flow that captures
    the ICICI Firebase C2 — NOT the flaky full-engine `DynamicAnalyzer.stimulate` path. Only reached
    AFTER the enable_dynamic gate; `capture_behavior`/the backend re-check it fail-closed. Lazy import so
    the deterministic pipeline never pulls the emulator stack unless a run actually happens. Any failure
    is swallowed to None so a capture problem degrades to static-only and never breaks the case."""
    settings = get_settings()
    try:
        # `engine/` lives at the repo ROOT, outside `backend/` — put it on sys.path (the backend runtime
        # only has `backend/` on the path; the test suite does this insert too) before the lazy import.
        import sys
        from pathlib import Path
        _repo_root = str(Path(__file__).resolve().parents[3])
        if _repo_root not in sys.path:
            sys.path.insert(0, _repo_root)
        from engine.dynamic.capture import capture_behavior  # lazy: heavy + optional

        with stage("orchestrator.dynamic", case=case_id):
            return capture_behavior(
                apk_path,
                package=static.package if static else "",
                avd=settings.dynamic_avd_name,
                window=settings.dynamic_window_sec,
                # OFFLINE_SINKHOLE cuts egress (safe default; net_urls still recovers URL-based C2 like the
                # Firebase project). DEV_OBSERVE lets the guest reach the network so the raw.pcap captures a
                # DIRECT-IP C2 (packed droppers) the Java hooks can't see — the isolated-AVD live-observe mode.
                contain=settings.dynamic_egress_policy == "OFFLINE_SINKHOLE",
                out_dir=str(EVIDENCE_DIR / case_id),
            )
    except Exception as exc:  # noqa: BLE001 — dynamic must degrade to static-only, never break the case
        log_event("orchestrator", "dynamic_failed", error=repr(exc))
        return None


def summarize(result: ScoreResult, package: str) -> str:
    """Deterministic plain-English finding. No 'verdict'/'guilty'/'clean' — a triage lead only."""
    who = package or "the sample"
    prio = result.overall_priority
    if prio is InvestigativePriority.INCONCLUSIVE:
        return (
            f"Inconclusive for {who}: the sandbox run did not exercise the app enough to judge "
            f"({result.coverage.note}). This is NOT a clearance — absence of observed behaviour can "
            "equally indicate evasion; route to a longer/instrumented run."
        )
    strong = [c for c in result.candidates
              if c.priority in (InvestigativePriority.HIGH, InvestigativePriority.CRITICAL)]
    if not strong:
        return (f"Low investigative priority for {who}: no corroborated command-and-control or "
                "data-exfiltration behaviour was observed.")
    top = max(strong, key=lambda c: c.score)
    dests = ", ".join(sorted({c.recovered_endpoint or c.endpoint.key for c in strong}))
    lines = ", ".join(ln.value.lower() for ln in top.lines_fired)
    contained = " Egress was sandbox-contained — this is the intended/attempted destination, not confirmed live delivery." \
        if any(c.binding.value == "authoritative" for c in strong) else ""
    return (
        f"Investigative priority {prio.value} for {who}: corroborated across independent lines ({lines}). "
        f"Recovered endpoint(s): {dests}.{contained} This is a triage lead for a human examiner."
    )

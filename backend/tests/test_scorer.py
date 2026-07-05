"""Golden scorer tests — the credibility gate. These outcomes are the product's whole claim."""
from __future__ import annotations

import json
from pathlib import Path

from app.pipeline.c2_scorer import score
from app.schemas import BehaviorReport, EvidenceLine, InvestigativePriority

FIX = Path(__file__).parent / "fixtures"


def load(name: str) -> BehaviorReport:
    return BehaviorReport.model_validate(json.loads((FIX / f"{name}_behavior.json").read_text()))


def test_hero_is_critical_via_three_independent_lines():
    r = score(None, load("hero"))
    assert r.overall_priority is InvestigativePriority.CRITICAL
    crit = [c for c in r.candidates if c.priority is InvestigativePriority.CRITICAL]
    assert crit, "expected a CRITICAL candidate"
    c = crit[0]
    # three GENUINELY independent lines + authoritative SSL_write binding
    assert set(c.lines_fired) == {EvidenceLine.DESTINATION, EvidenceLine.PAYLOAD, EvidenceLine.BEHAVIOUR}
    assert c.binding.value == "authoritative"
    # the CRITICAL destination is the bad-ASN direct-IP, NOT telegram
    assert c.endpoint.ip and not c.endpoint.host


def test_telegram_destination_badness_is_not_assumed_from_brand():
    r = score(None, load("hero"))
    tele = [c for c in r.candidates if c.service == "telegram"]
    assert tele, "telegram channel should be surfaced"
    # telegram fires payload+behaviour (HIGH), but DESTINATION does NOT fire on the brand alone
    assert EvidenceLine.DESTINATION not in tele[0].lines_fired
    assert tele[0].priority is InvestigativePriority.HIGH


def test_benign_stays_low_no_false_alarm():
    r = score(None, load("benign"))
    assert r.overall_priority is InvestigativePriority.LOW


def test_dormant_is_inconclusive_never_clean():
    r = score(None, load("dormant"))
    assert r.overall_priority is InvestigativePriority.INCONCLUSIVE
    assert r.overall_priority is not InvestigativePriority.LOW
    assert not r.coverage.adequate


def test_evasive_detect_then_exit_is_degraded_high():
    r = score(None, load("evasive"))
    assert r.overall_priority is InvestigativePriority.HIGH
    assert any(c.evidence_degraded for c in r.candidates)


def test_scorer_uses_no_ai():
    # The decider must be pure code. Guard against anyone importing/calling an AI client here.
    import app.pipeline.c2_scorer as m

    src = Path(m.__file__).read_text()
    for forbidden in ("import openai", "from openai", "chat.completions", "app.ai", "Bifrost", "bifrost_base_url"):
        assert forbidden not in src, f"the decider must not use AI — found {forbidden!r}"


def test_private_ip_does_not_fire_destination_signal():
    """Emulator/internal IPs (10.0.2.2, 127.0.0.1) must not be treated as C2 destinations."""
    from app.pipeline.c2_scorer import _is_public_ip
    from app.schemas import BehaviorEvent, BehaviorReport, EvidenceLine, NetInfo, RunMeta

    assert not _is_public_ip("10.0.2.2") and not _is_public_ip("127.0.0.1")
    assert _is_public_ip("45.147.230.10")

    b = BehaviorReport(
        sample_id="x", package="p", run=RunMeta(coverage=0.6, activities_exercised=3),
        events=[BehaviorEvent(seq=1, ts=1.0, source="frida", category="network", api="SSL_write",
                              summary="post to emulator gateway",
                              net=NetInfo(dst_ip="10.0.2.2", dst_port=443, decrypted=True))],
    )
    r = score(None, b)
    for c in r.candidates:
        if c.endpoint.ip == "10.0.2.2":
            assert EvidenceLine.DESTINATION not in c.lines_fired

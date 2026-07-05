"""End-to-end integration: orchestrator wires the stages, MITRE is populated, report renders honestly."""
from __future__ import annotations

import json
from pathlib import Path

from app.pipeline.orchestrator import analyze
from app.schemas import BehaviorReport, InvestigativePriority

FIX = Path(__file__).parent / "fixtures"


def beh(name: str) -> BehaviorReport:
    return BehaviorReport.model_validate(json.loads((FIX / f"{name}_behavior.json").read_text()))


def test_orchestrator_hero_end_to_end_with_mitre():
    case = analyze("CID-2026-0001", "sha256:hero", behavior=beh("hero"))
    assert case.priority is InvestigativePriority.CRITICAL
    # the integration gap the verifier caught: MITRE must now be populated
    assert case.score and case.score.mitre, "ScoreResult.mitre must be wired by the orchestrator"
    ids = {t.id for t in case.score.mitre}
    assert any(i.startswith("T1636") for i in ids), "expected contacts/SMS technique"
    # plain-English finding exists and avoids verdict language
    low = case.plain_english.lower()
    assert low and "guilty" not in low and "verdict" not in low


def test_orchestrator_dormant_inconclusive_never_clean():
    case = analyze("CID-2026-0002", "sha256:dormant", behavior=beh("dormant"))
    assert case.priority is InvestigativePriority.INCONCLUSIVE
    low = case.plain_english.lower()
    assert "not a clearance" in low and "evasion" in low


def test_report_pdf_renders_and_is_honest():
    from app.report.builder import render_html, render_pdf

    case = analyze("CID-2026-0001", "sha256:hero", behavior=beh("hero"))
    html = render_html(case)
    assert isinstance(html, str) and html
    # honesty at the artefact level
    assert "65B" not in html, "repealed IEA §65B must never appear on a generated artefact"
    assert "Part A" in html and "Part B" in html, "two-part BSA §63 worksheet"
    assert "Investigative priority" in html or "investigative priority" in html.lower()

    pdf = render_pdf(case)
    data = pdf if isinstance(pdf, (bytes, bytearray)) else Path(pdf).read_bytes()
    assert bytes(data[:4]) == b"%PDF"

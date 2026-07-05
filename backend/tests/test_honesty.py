"""Honesty lints — machine-enforce the project's calibrated-honesty rules across the whole system.

These are blocking CI gates: a red honesty test must fail the build.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.pipeline.orchestrator import analyze
from app.schemas import BehaviorReport

FIX = Path(__file__).parent / "fixtures"
APP = Path(__file__).resolve().parent.parent / "app"
ENGINE = Path(__file__).resolve().parent.parent.parent / "engine"


def beh(name: str) -> BehaviorReport:
    return BehaviorReport.model_validate(json.loads((FIX / f"{name}_behavior.json").read_text()))


def test_no_65B_in_generated_report():
    from app.report.builder import render_html

    html = render_html(analyze("C1", "sha256:hero", behavior=beh("hero")))
    # BSA 2023 §63 is operative; the repealed IEA §65B must NEVER appear on a generated artefact.
    assert "65B" not in html and "§65B" not in html


def test_65B_absent_from_report_source():
    # the template + builder must not hard-code repealed law
    for f in [APP / "report" / "templates" / "report.html.j2", APP / "report" / "builder.py"]:
        if f.exists():
            assert "65B" not in f.read_text(), f"{f} references repealed §65B"


@pytest.mark.parametrize("name", ["hero", "benign", "dormant", "evasive"])
def test_no_verdict_language_in_plain_english(name):
    case = analyze("C", f"sha256:{name}", behavior=beh(name))
    low = case.plain_english.lower()
    for word in ("verdict", "guilty"):
        assert word not in low, f"{name} summary used forbidden word {word!r}"
    # never AFFIRMATIVELY clear the sample (negated disclaimers like "not a clearance" are fine)
    for affirmative in ("is clean", "is safe", "is benign", "appears clean", "appears safe", "no malware"):
        assert affirmative not in low, f"{name} summary affirmatively cleared the sample: {affirmative!r}"


def test_ai_is_strictly_additive_never_in_the_decision_path():
    # the scorer + orchestrator must not import/consume the AI gateway — the score cannot depend on AI
    for mod in ("pipeline/c2_scorer.py", "pipeline/orchestrator.py", "pipeline/mitre.py"):
        src = (APP / mod).read_text()
        assert "app.ai" not in src and "import openai" not in src, f"{mod} pulls AI into the decision path"

    # the CODE default is off; a deployment .env may enable the edge, and the score is STILL unaffected
    # because the decision path above imports no AI — that is what makes it strictly-additive.
    from app.config import Settings

    assert Settings.model_fields["ai_enabled"].default is False, "AI edge must DEFAULT off (strictly-additive)"


def test_priority_enum_has_inconclusive_everywhere_it_matters():
    # dormant must be INCONCLUSIVE, never LOW/clean (coverage gate)
    case = analyze("C", "sha256:dormant", behavior=beh("dormant"))
    assert case.priority.value == "INCONCLUSIVE"

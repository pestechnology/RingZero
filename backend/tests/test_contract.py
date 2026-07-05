"""Phase 1: the contract is frozen and the golden fixtures conform to it."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from app.schemas import SCHEMA_VERSION, BehaviorReport, InvestigativePriority

FIX = Path(__file__).parent / "fixtures"
BEHAVIOR_FIXTURES = ["hero", "benign", "dormant", "evasive"]


def _load(name: str) -> dict:
    return json.loads((FIX / f"{name}_behavior.json").read_text())


def test_schema_version_is_frozen():
    assert SCHEMA_VERSION == "behavior.v1"


def test_priority_includes_inconclusive():
    # Honesty invariant: dormant/low-coverage is INCONCLUSIVE, never silently LOW/"clean".
    assert "INCONCLUSIVE" in {p.value for p in InvestigativePriority}


@pytest.mark.parametrize("name", BEHAVIOR_FIXTURES)
def test_fixture_parses_as_behavior_report(name):
    report = BehaviorReport.model_validate(_load(name))
    assert report.schema_version == "behavior.v1"
    assert report.events, "fixture should have at least one event"
    assert all(e.seq > 0 for e in report.events)


@pytest.mark.parametrize("name", BEHAVIOR_FIXTURES)
def test_fixture_validates_against_generated_jsonschema(name):
    schema = BehaviorReport.model_json_schema()
    jsonschema.validate(instance=_load(name), schema=schema)


def test_fixtures_cover_the_three_priority_scenarios():
    # These fixtures are the ground truth for the P3 scorer golden tests.
    hero = BehaviorReport.model_validate(_load("hero"))
    dormant = BehaviorReport.model_validate(_load("dormant"))
    evasive = BehaviorReport.model_validate(_load("evasive"))
    # hero: adequate coverage + real network exfil
    assert hero.run.coverage > 0.5 and any(e.category.value == "network" for e in hero.events)
    # dormant: low coverage, no evasion, no network -> must become INCONCLUSIVE downstream
    assert dormant.run.coverage < 0.2 and not dormant.run.emulator_detection_fired
    assert not any(e.category.value == "network" for e in dormant.events)
    # evasive: detect-then-exit -> evidence-degraded HIGH downstream (distinct from dormant)
    assert evasive.run.emulator_detection_fired

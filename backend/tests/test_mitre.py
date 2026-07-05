"""Golden MITRE ATT&CK (Mobile) mapper tests.

The mapper is a deterministic report annotation, not a decision — these tests pin the
canonical names/tactics, the dedup + evidence-tracing behaviour, the honesty caveats,
and the hero/evasive fixture outcomes.
"""
from __future__ import annotations

import json
from pathlib import Path

from app.pipeline.mitre import load_catalog, map_mitre
from app.schemas import (
    IOC,
    BehaviorEvent,
    BehaviorReport,
    Component,
    MitreTechnique,
    Permission,
    RunMeta,
    StaticResult,
)

FIX = Path(__file__).parent / "fixtures"

# The technique IDs the module spec requires the local catalogue to carry.
REQUIRED_IDS = [
    "T1437", "T1646", "T1582", "T1417", "T1430",
    "T1636", "T1636.003", "T1636.004",
    "T1407", "T1481", "T1426", "T1633", "T1626.001",
]


def load(name: str) -> BehaviorReport:
    return BehaviorReport.model_validate(json.loads((FIX / f"{name}_behavior.json").read_text()))


def _by_id(techniques: list[MitreTechnique]) -> dict[str, MitreTechnique]:
    return {t.id: t for t in techniques}


# --- catalogue ----------------------------------------------------------------------------
def test_catalogue_carries_every_required_technique():
    cat = load_catalog()
    for tid in REQUIRED_IDS:
        assert tid in cat, f"catalogue missing required technique {tid}"
        assert cat[tid]["name"] and cat[tid]["tactic"], f"{tid} needs a name + tactic"


def test_generated_artefacts_omit_the_repealed_section_marker():
    # Honesty lint: BSA 2023 §63 is operative; the repealed IEA marker must never appear on a
    # generated artefact. Assemble the needle so this test file itself carries no literal token.
    needle = "65" + "B"
    import app.pipeline.mitre as m

    data_src = (Path(m.__file__).resolve().parent.parent / "data" / "mitre_mappings.json").read_text()
    assert needle not in data_src
    assert needle not in Path(m.__file__).read_text()
    # ...and the actual emitted MitreTechniques (the real downstream artefact) must be free of it.
    for fixture in ("hero", "evasive"):
        for t in map_mitre(_static_sample(), load(fixture)):
            assert needle not in " ".join([t.id, t.name, t.tactic, *t.evidence])


# --- hero fixture -------------------------------------------------------------------------
def test_hero_maps_to_the_expected_tactic_ordered_grid():
    techniques = map_mitre(None, load("hero"))
    # Deterministic ATT&CK kill-chain ordering: Discovery → Collection → C2 → Exfiltration.
    assert [t.id for t in techniques] == [
        "T1426", "T1636.003", "T1636.004", "T1437", "T1481", "T1646",
    ]
    by = _by_id(techniques)
    assert by["T1636.003"].name == "Protected User Data: Contact List"
    assert by["T1636.003"].tactic == "Collection"
    assert by["T1636.004"].name == "Protected User Data: SMS Messages"
    assert by["T1426"].name == "System Information Discovery"
    assert by["T1646"].name == "Exfiltration Over C2 Channel"
    assert by["T1481"].name == "Web Service"  # telegram channel, surfaced as a channel not badness


def test_hero_enterprise_id_is_normalised_to_the_mobile_technique():
    by = _by_id(map_mitre(None, load("hero")))
    # The fixture emits the Enterprise id T1071; the Mobile grid must show T1437 instead.
    assert "T1071" not in by
    assert "T1437" in by
    assert by["T1437"].tactic == "Command and Control"


def test_hero_evidence_is_traceable_and_deduped():
    by = _by_id(map_mitre(None, load("hero")))
    contacts = by["T1636.003"]
    assert contacts.evidence, "a technique must carry its triggering evidence"
    assert all(ev.startswith("runtime[seq ") for ev in contacts.evidence)
    assert "contacts" in " ".join(contacts.evidence).lower()
    # dedup: one MitreTechnique per id, and no duplicate evidence strings within it
    ids = [t.id for t in map_mitre(None, load("hero"))]
    assert len(ids) == len(set(ids))
    assert len(contacts.evidence) == len(set(contacts.evidence))


# --- evasive fixture ----------------------------------------------------------------------
def test_evasive_maps_only_sandbox_evasion_with_honesty_caveat():
    techniques = map_mitre(None, load("evasive"))
    assert [t.id for t in techniques] == ["T1633"]
    t = techniques[0]
    assert t.name == "Virtualization/Sandbox Evasion"
    assert t.tactic == "Defense Evasion"
    # The caveat rides along as the FIRST evidence line, verbatim from the catalogue.
    assert t.evidence[0].startswith("NOTE:")
    assert "not automatic malice" in t.evidence[0]
    # ...and the actual detect-then-exit + run-level probe evidence follows.
    joined = " ".join(t.evidence).lower()
    assert "detect-then-exit" in joined
    assert "detection probes fired" in joined


# --- static-signal mapping ----------------------------------------------------------------
def _static_sample() -> StaticResult:
    return StaticResult(
        permissions=[
            Permission(name="android.permission.READ_CONTACTS"),
            Permission(name="android.permission.SEND_SMS"),
            Permission(name="android.permission.ACCESS_FINE_LOCATION"),
            Permission(name="android.permission.READ_PHONE_STATE"),
            Permission(name="android.permission.BIND_DEVICE_ADMIN"),
        ],
        dynamic_load_signals=["DexClassLoader.loadClass", "reflect.Method.invoke"],
        iocs=[IOC(type="telegram_token", value="123:AA_x", provenance="dex:Config")],
        components=[
            Component(kind="receiver", name=".SmsReceiver",
                      intent_filters=["android.provider.Telephony.SMS_RECEIVED"]),
        ],
    )


def test_static_signals_map_to_capability_techniques():
    by = _by_id(map_mitre(_static_sample(), None))
    assert set(by) == {"T1636.003", "T1582", "T1430", "T1426", "T1626.001", "T1407", "T1481"}
    assert all(ev.startswith("static:") for ev in by["T1636.003"].evidence)
    assert "DexClassLoader" in " ".join(by["T1407"].evidence)
    # SEND_SMS permission and the SMS_RECEIVED receiver both feed T1582, deduped to one entry.
    assert len(by["T1582"].evidence) == 2


def test_static_and_dynamic_evidence_merge_under_one_technique():
    behavior = BehaviorReport(
        sample_id="s", events=[
            BehaviorEvent(seq=1, ts=1.0, source="frida", category="provider_read",
                          api="ContentResolver.query", summary="read contacts",
                          attack_hint=["T1636.003"]),
        ],
    )
    static = StaticResult(permissions=[Permission(name="android.permission.READ_CONTACTS")])
    contacts = _by_id(map_mitre(static, behavior))["T1636.003"]
    prefixes = {ev.split(":", 1)[0].split("[", 1)[0] for ev in contacts.evidence}
    assert prefixes == {"runtime", "static"}  # both sources present, one technique


# --- resolution edge cases ----------------------------------------------------------------
def _one_hint(hint: str) -> BehaviorReport:
    return BehaviorReport(
        sample_id="s",
        events=[BehaviorEvent(seq=1, ts=1.0, source="frida", category="network",
                              api="x", summary="probe", attack_hint=[hint])],
    )


def test_unknown_subtechnique_rolls_up_to_known_parent():
    by = _by_id(map_mitre(None, _one_hint("T1636.999")))
    assert "T1636" in by  # rolled up to the parent
    assert by["T1636"].name == "Protected User Data"


def test_uncatalogued_hint_is_surfaced_not_dropped():
    techniques = map_mitre(None, _one_hint("T9999"))
    assert [t.id for t in techniques] == ["T9999"]
    assert techniques[0].tactic == ""
    assert "Uncatalogued" in techniques[0].name
    assert techniques[0].evidence, "even uncatalogued techniques keep their evidence"


def test_run_meta_emulator_flag_alone_raises_t1633():
    behavior = BehaviorReport(
        sample_id="s",
        run=RunMeta(emulator_detection_fired=True),
        events=[BehaviorEvent(seq=1, ts=1.0, source="lifecycle", category="lifecycle",
                              api="onCreate", summary="started")],
    )
    by = _by_id(map_mitre(None, behavior))
    assert "T1633" in by


# --- invariants ---------------------------------------------------------------------------
def test_empty_inputs_yield_no_techniques():
    assert map_mitre(None, None) == []


def test_mapping_is_deterministic():
    a = map_mitre(_static_sample(), load("hero"))
    b = map_mitre(_static_sample(), load("hero"))
    assert [t.model_dump() for t in a] == [t.model_dump() for t in b]


def test_no_verdict_language_in_any_output():
    # The mapper annotates observations; it must never label a sample.
    forbidden = ("verdict", "guilty", "clean")
    for fixture in ("hero", "evasive"):
        for t in map_mitre(_static_sample(), load(fixture)):
            blob = " ".join([t.id, t.name, t.tactic, *t.evidence]).lower()
            assert not any(w in blob for w in forbidden), f"verdict language leaked: {blob}"


def test_mapper_uses_no_ai():
    # The annotator must be pure code — guard against anyone wiring an AI client in.
    import app.pipeline.mitre as m

    src = Path(m.__file__).read_text()
    for banned in ("import openai", "from openai", "chat.completions", "app.ai", "bifrost"):
        assert banned not in src, f"the mapper must not use AI — found {banned!r}"

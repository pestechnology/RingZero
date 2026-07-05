"""MITRE ATT&CK (Mobile) mapper — deterministic evidence → technique catalogue.

Maps a `BehaviorReport`'s event `attack_hint` IDs and a `StaticResult`'s signals onto a
curated, local subset of the ATT&CK for Mobile matrix (`app/data/mitre_mappings.json`),
deduping to ONE `MitreTechnique` per technique carrying its canonical name, ATT&CK tactic,
and the *triggering evidence* (traceable back to the event seq / static signal that fired it).

INVARIANTS (this is a report annotation, NOT a decision — mirror the scorer's honesty bar):
  * NO LLM / no inference of maliciousness — a pure rule table → reproducible + explainable.
  * A technique tag is an OBSERVATION, never a verdict. Nothing here emits
    "verdict"/"guilty"/"clean" for a sample. T1633 (sandbox evasion) carries an explicit
    caveat surfaced as its first evidence line: an evasion *indicator*, not automatic malice
    (banking/DRM/anti-cheat legitimately harden) — consistent with the scorer.
  * Enterprise IDs seen in the wild (e.g. T1071) are normalised to their Mobile equivalent
    (T1437) via the catalogue's alias table, so the grid stays Mobile-matrix-consistent.
  * Unknown/uncatalogued hint IDs are SURFACED (flagged, tactic left blank), never silently
    dropped — absence of a mapping must not hide observed behaviour.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from app.schemas import BehaviorReport, MitreTechnique, StaticResult
from app.tracing import log_event, stage

__all__ = ["map_mitre", "load_catalog"]

_DATA = Path(__file__).resolve().parent.parent / "data" / "mitre_mappings.json"
_TACTIC_FALLBACK = 999  # unknown/blank tactics sort to the end of the grid, deterministically

# --- static-signal rule tables (deterministic; no maliciousness inferred here) -------------
# Permission leaf name (case-insensitive) → ATT&CK Mobile technique it demonstrates capability for.
_PERM_TO_TECHNIQUE = {
    "READ_CONTACTS": "T1636.003",
    "READ_SMS": "T1636.004",
    "RECEIVE_SMS": "T1636.004",
    "READ_CALL_LOG": "T1636.002",
    "READ_CALENDAR": "T1636.001",
    "SEND_SMS": "T1582",
    "WRITE_SMS": "T1582",
    "ACCESS_FINE_LOCATION": "T1430",
    "ACCESS_COARSE_LOCATION": "T1430",
    "ACCESS_BACKGROUND_LOCATION": "T1430",
    "READ_PHONE_STATE": "T1426",
    "READ_PHONE_NUMBERS": "T1426",
    "BIND_ACCESSIBILITY_SERVICE": "T1417",
    "BIND_DEVICE_ADMIN": "T1626.001",
}
# Recovered-IOC type → the C2 *channel* technique it evidences (a channel label, not badness).
_IOC_TO_TECHNIQUE = {
    "telegram_token": "T1481",
    "discord_webhook": "T1481",
}


# --- catalogue loading --------------------------------------------------------------------
@lru_cache(maxsize=1)
def _catalog() -> dict:
    raw = json.loads(_DATA.read_text(encoding="utf-8"))
    return {
        "techniques": raw.get("techniques", {}),
        "aliases": raw.get("aliases", {}),
        "tactic_order": {t: i for i, t in enumerate(raw.get("tactic_order", []))},
    }


def load_catalog() -> dict[str, dict]:
    """Return a copy of the id → {name, tactic[, caveat]} technique table (for report/UI use)."""
    return dict(_catalog()["techniques"])


def _resolve(tid: str) -> tuple[str, dict | None]:
    """Normalise a raw hint id → (canonical_id, catalogue_entry|None).

    Alias (Enterprise→Mobile) → exact match → parent-technique roll-up → uncatalogued.
    """
    techniques = _catalog()["techniques"]
    aliases = _catalog()["aliases"]
    tid = aliases.get(tid, tid)
    if tid in techniques:
        return tid, techniques[tid]
    parent = aliases.get(tid.split(".", 1)[0], tid.split(".", 1)[0])
    if parent in techniques:
        return parent, techniques[parent]  # roll an unknown sub-technique up to its known parent
    return tid, None


# --- collection ---------------------------------------------------------------------------
def _add(store: dict[str, dict], tid: str, evidence: str) -> None:
    rid, entry = _resolve(tid.strip())
    slot = store.get(rid)
    if slot is None:
        slot = {"id": rid, "entry": entry, "evidence": []}
        store[rid] = slot
    if evidence and evidence not in slot["evidence"]:
        slot["evidence"].append(evidence)


def _from_behavior(behavior: BehaviorReport, store: dict[str, dict]) -> None:
    for e in sorted(behavior.events, key=lambda x: x.seq):
        if not e.attack_hint:
            continue
        label = (e.summary or f"{e.category.value} {e.api}").strip()
        evidence = f"runtime[seq {e.seq}]: {label}"
        for hint in e.attack_hint:
            if hint and hint.strip():
                _add(store, hint, evidence)
    # Run-level evasion signal (complements the per-event T1633 hints; deduped by id).
    if behavior.run.emulator_detection_fired:
        _add(store, "T1633", "runtime: emulator/sandbox detection probes fired during the run")


def _from_static(static: StaticResult, store: dict[str, dict]) -> None:
    for perm in static.permissions:
        tid = _PERM_TO_TECHNIQUE.get(perm.name.rsplit(".", 1)[-1].upper())
        if tid:
            _add(store, tid, f"static: declared permission {perm.name}")
    if static.dynamic_load_signals:
        detail = ", ".join(static.dynamic_load_signals[:3])
        _add(store, "T1407", f"static: runtime code loading — {detail}")
    for ioc in static.iocs:
        tid = _IOC_TO_TECHNIQUE.get(ioc.type)
        if tid:
            _add(store, tid, f"static: recovered {ioc.type} channel — {ioc.value} ({ioc.provenance})")
    for comp in static.components:
        if comp.kind == "receiver" and any("SMS_RECEIVED" in f.upper() for f in comp.intent_filters):
            _add(store, "T1582", f"static: receiver on SMS_RECEIVED — {comp.name}")
        if (comp.permission or "").rsplit(".", 1)[-1].upper() == "BIND_DEVICE_ADMIN":
            _add(store, "T1626.001", f"static: device-admin component — {comp.name}")


# --- assembly -----------------------------------------------------------------------------
def _finalize(store: dict[str, dict]) -> list[MitreTechnique]:
    order = _catalog()["tactic_order"]
    techniques: list[MitreTechnique] = []
    for slot in store.values():
        entry = slot["entry"]
        evidence = list(slot["evidence"])
        if entry is None:
            name = "Uncatalogued ATT&CK technique — no local mapping; verify manually"
            tactic = ""
        else:
            name = entry["name"]
            tactic = entry.get("tactic", "")
            caveat = entry.get("caveat")
            if caveat:  # honesty framing rides along as the first evidence line
                evidence = [f"NOTE: {caveat}", *evidence]
        techniques.append(MitreTechnique(id=slot["id"], name=name, tactic=tactic, evidence=evidence))
    # Deterministic order: ATT&CK kill-chain tactic, then technique id.
    techniques.sort(key=lambda t: (order.get(t.tactic, _TACTIC_FALLBACK), t.id))
    return techniques


def map_mitre(static: StaticResult | None, behavior: BehaviorReport | None) -> list[MitreTechnique]:
    """Deterministically map behaviour `attack_hint`s + static signals → deduped MitreTechniques.

    Returns a stable, tactic-ordered list; the same inputs always yield byte-identical output.
    """
    with stage("mitre"):
        store: dict[str, dict] = {}
        if behavior is not None:
            _from_behavior(behavior, store)
        if static is not None:
            _from_static(static, store)
        techniques = _finalize(store)
        uncatalogued = [s["id"] for s in store.values() if s["entry"] is None]
        if uncatalogued:
            log_event("mitre", "uncatalogued_hints", ids=uncatalogued)
        log_event("mitre", "mapped", techniques=len(techniques), ids=[t.id for t in techniques])
        return techniques

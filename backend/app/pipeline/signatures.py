"""Data-driven signature loading + matching for the static engine.

Loads the curated signature tables from ``app/data/*.json`` (packers, evasion markers,
suspicious API references) and matches them against text. Pure and fail-safe:

  * NO androguard / AI imports — importable and unit-testable without an APK.
  * A missing/corrupt data file degrades to an EMPTY table (the engine keeps running), it
    never raises. Signatures are recognition hints for a human examiner, never a verdict.

Keeping signatures in JSON (not Python) is the maintainability win: an analyst can add a new
packer or evasion marker without touching engine code, and the honesty lint scans the files.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# marker tables are lists of (marker_lowercased, human_label)
MarkerTable = list[tuple[str, str]]


def _load_json(name: str) -> dict:
    try:
        return json.loads((_DATA_DIR / name).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 — a bad/absent data file must not break the worker
        return {}


@lru_cache(maxsize=1)
def load_packer_signatures() -> dict[str, str]:
    """{lower-cased native-lib/asset substring -> packer display name}."""
    raw = _load_json("packer_signatures.json")
    libs = raw.get("native_libs", {})
    return {str(k).lower(): str(v) for k, v in libs.items() if isinstance(v, str)}


@lru_cache(maxsize=1)
def load_staged_asset_names() -> list[str]:
    raw = _load_json("packer_signatures.json")
    return [str(x).lower() for x in raw.get("staged_asset_names", []) if isinstance(x, str)]


def _load_categories(file_name: str) -> dict[str, MarkerTable]:
    raw = _load_json(file_name)
    cats = raw.get("categories", {})
    out: dict[str, MarkerTable] = {}
    for cat, entries in cats.items():
        table: MarkerTable = []
        for e in entries if isinstance(entries, list) else []:
            marker = str(e.get("marker", "")).lower().strip()
            label = str(e.get("label", "")).strip()
            if marker and label:
                table.append((marker, label))
        if table:
            out[cat] = table
    return out


@lru_cache(maxsize=1)
def load_evasion_signatures() -> dict[str, MarkerTable]:
    """{category -> [(marker, label)]} of anti-analysis / evasion markers."""
    return _load_categories("evasion_signatures.json")


@lru_cache(maxsize=1)
def load_api_signatures() -> dict[str, MarkerTable]:
    """{category -> [(marker, label)]} of suspicious/notable API references."""
    return _load_categories("dex_api_signatures.json")


# ------------------------------------------------------------------- matching ---
def match_markers(haystack_lower: str, categories: dict[str, MarkerTable]) -> list[str]:
    """Return the deduped labels whose marker is a substring of ``haystack_lower``.

    ``haystack_lower`` MUST already be lower-cased by the caller (markers are stored
    lower-cased). Output is ordered by category, then first-seen, so it is deterministic.
    """
    out: list[str] = []
    seen: set[str] = set()
    for _cat, table in categories.items():
        for marker, label in table:
            if label in seen:
                continue
            if marker in haystack_lower:
                out.append(label)
                seen.add(label)
    return out


def match_packers(names_lower: list[str]) -> list[str]:
    """Recognised packer display names present among the given lower-cased file/lib names."""
    sigs = load_packer_signatures()
    found: list[str] = []
    for hay in names_lower:
        for sig, packer in sigs.items():
            if sig in hay and packer not in found:
                found.append(packer)
    return found

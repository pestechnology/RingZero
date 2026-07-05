"""YARA scanning for the static path — compile ``rules/*.yar`` and match DEX / .so / asset bytes.

Wraps ``yara-python`` (already a project dependency) so the engine can flag known packers and
evasion clusters that plain substring signatures miss. Fully graceful:

  * if ``yara`` is not importable, or the ``rules/`` dir is empty, or a rule file fails to
    compile, scanning returns ``[]`` — the engine keeps running (a YARA gap is a coverage note,
    never a crash and never a verdict).
  * each rule FILE is compiled independently so one malformed file can't disable the rest.
  * matches are bounded by a per-scan timeout so a pathological input can't hang the worker.

A hit is a recognition HINT for the examiner; rule metadata (``family``/``note``) rides along.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules"
_SCAN_TIMEOUT_S = 10


def _yara():
    try:
        import yara  # noqa: PLC0415 — optional, imported lazily so absence degrades gracefully
        return yara
    except Exception:  # noqa: BLE001
        return None


@lru_cache(maxsize=1)
def _compiled() -> list:
    """Compile every ``*.yar`` in RULES_DIR, one file at a time (robust to a bad file)."""
    yara = _yara()
    if yara is None or not RULES_DIR.is_dir():
        return []
    compiled = []
    for path in sorted(RULES_DIR.glob("*.yar")):
        try:
            compiled.append(yara.compile(filepath=str(path)))
        except Exception:  # noqa: BLE001 — skip a malformed rule file, keep the others
            continue
    return compiled


def available() -> bool:
    """True when YARA is importable AND at least one rule file compiled."""
    return bool(_compiled())


def scan_bytes(data: bytes) -> list[str]:
    """Return the deduped rule 'family' (or rule name) labels matching ``data``."""
    if not data:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for rules in _compiled():
        try:
            for m in rules.match(data=data, timeout=_SCAN_TIMEOUT_S):
                label = (m.meta or {}).get("family") or m.rule
                if label not in seen:
                    seen.add(label)
                    out.append(label)
        except Exception:  # noqa: BLE001 — a scan failure on one blob must not abort the stage
            continue
    return out


def scan_many(chunks) -> list[str]:
    """Scan several byte blobs (DEX files, .so libs, assets); return deduped labels."""
    out: list[str] = []
    seen: set[str] = set()
    for data in chunks:
        for label in scan_bytes(data):
            if label not in seen:
                seen.add(label)
                out.append(label)
    return out

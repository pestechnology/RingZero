"""Deeper DEX analysis — signature matching over the string pool + identifier-obfuscation.

The DEX string pool stores type descriptors (``Ljavax/crypto/Cipher;``) and method/field names
(``getDeviceId``) as strings alongside string literals, so a curated signature table over the
full pool recovers API-level capability WITHOUT the cost of a full cross-reference graph
(verified against real APKs). Pure and unit-testable — takes already-extracted strings/names,
imports no androguard.

Everything here is a CAPABILITY / INDICATOR observation for the examiner, never a verdict.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

from app.pipeline.signatures import load_api_signatures, load_evasion_signatures, match_markers


def _blob(strings: Iterable[str]) -> str:
    return "\n".join(s for s in strings if s).lower()


def detect_suspicious_apis(strings: Iterable[str]) -> list[str]:
    """Notable API references (SMS/contacts, device-id, dynamic loading, accessibility, …)."""
    return match_markers(_blob(strings), load_api_signatures())


def detect_evasion(strings: Iterable[str]) -> list[str]:
    """Anti-analysis / evasion markers (emulator, root, anti-debug, anti-instrumentation)."""
    return match_markers(_blob(strings), load_evasion_signatures())


# --- identifier obfuscation (ProGuard/R8/DexGuard-style renaming) ----------------
_LEAF_RE = re.compile(r"[.$/]")
# a renamed class leaf is 1–2 lowercase letters (a, ab, a1 is left out — digits are legitimate)
_RENAMED_RE = re.compile(r"^[a-z]{1,2}$")


def _leaf(class_name: str) -> str:
    """Simple (unqualified) class name from a descriptor or dotted name."""
    name = class_name.strip().lstrip("L").rstrip(";")
    parts = _LEAF_RE.split(name)
    return parts[-1] if parts else name


def name_obfuscation_ratio(class_names: Iterable[str]) -> float:
    """Fraction of app classes whose leaf name looks machine-renamed (1–2 lowercase letters).

    A high ratio (~>0.35) is a strong identifier-obfuscation signal (ProGuard/R8/DexGuard).
    Framework/library packages (android*, kotlin*, java*, com.google.*) are excluded so a normal
    app that merely ships obfuscated dependencies is not over-scored — we measure the APP's code.
    """
    total = 0
    renamed = 0
    skip_prefixes = ("landroid", "landroidx", "lkotlin", "ljava", "ljavax", "lcom/google",
                     "android", "androidx", "kotlin", "java", "javax", "com.google")
    for cn in class_names:
        low = cn.strip().lower()
        if not low or any(low.startswith(p) for p in skip_prefixes):
            continue
        total += 1
        if _RENAMED_RE.match(_leaf(cn)):
            renamed += 1
    return renamed / total if total else 0.0


def obfuscation_notes(class_names: Iterable[str]) -> tuple[float, list[str]]:
    """(ratio, notes) — a small human note when identifier obfuscation is significant."""
    ratio = name_obfuscation_ratio(class_names)
    notes: list[str] = []
    if ratio >= 0.35:
        notes.append(
            f"identifier obfuscation: {round(ratio * 100)}% of app classes are machine-renamed "
            "(1–2 letter names) — consistent with ProGuard/R8/DexGuard; complicates static reading."
        )
    return ratio, notes

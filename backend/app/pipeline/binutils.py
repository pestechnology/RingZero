"""Binary utilities for static analysis — entropy + printable-string carving.

Pure, dependency-free (stdlib + re only). Importable and unit-testable WITHOUT androguard
or an APK — these helpers take ``bytes``/``str`` and return facts, never a verdict.

Used to:
  * measure Shannon entropy of DEX / native / asset bytes (packing/encryption hint), and
  * carve printable ASCII and UTF-16LE strings out of native ``.so`` libraries and binary
    config assets so they can be fed to the (separate) IOC extractor and signature matchers.

Honesty note: high entropy is an obfuscation/encryption HINT, not proof of malice — compiled
native code and compressed media are legitimately high-entropy. The engine reports it as a hint.
"""
from __future__ import annotations

import math
import re
from collections import Counter

# ------------------------------------------------------------------- entropy ---
# Interpretation bands for byte-level Shannon entropy (bits per byte, 0..8).
ENTROPY_LOW = 6.0        # source/text/typical dex code
ENTROPY_HIGH = 7.2       # compressed / encrypted / packed territory


def shannon_entropy(data: bytes) -> float:
    """Byte-level Shannon entropy in bits/byte (0.0 .. 8.0). Empty input -> 0.0."""
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def classify_entropy(entropy: float) -> str:
    """Human band for an entropy value (a hint, not a verdict)."""
    if entropy >= ENTROPY_HIGH:
        return "high (compressed/encrypted/packed)"
    if entropy >= ENTROPY_LOW:
        return "medium"
    return "low"


def is_high_entropy(data: bytes) -> bool:
    return shannon_entropy(data) >= ENTROPY_HIGH


# ------------------------------------------------------------ string carving ---
_ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}")
_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}")


def ascii_strings(data: bytes, min_len: int = 4) -> list[str]:
    """Printable-ASCII runs of length >= ``min_len`` (the classic ``strings`` scan)."""
    if not data:
        return []
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % max(1, min_len))
    return [m.group().decode("ascii", "ignore") for m in pat.finditer(data)]


def utf16le_strings(data: bytes, min_len: int = 4) -> list[str]:
    """Printable UTF-16LE runs (common in Windows-origin resources / some obfuscators)."""
    if not data:
        return []
    pat = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % max(1, min_len))
    return [m.group().decode("utf-16-le", "ignore") for m in pat.finditer(data)]


def carve_strings(data: bytes, min_len: int = 4, cap: int = 20000) -> list[str]:
    """ASCII + UTF-16LE printable strings, de-duplicated (order-preserving), capped.

    ``cap`` bounds the number of returned strings so a huge blob cannot blow up memory or the
    downstream IOC pass (a defensive limit; the truncation is reported by the caller).
    """
    out: list[str] = []
    seen: set[str] = set()
    for s in ascii_strings(data, min_len):
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= cap:
                return out
    for s in utf16le_strings(data, min_len):
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= cap:
                return out
    return out

"""Lightweight string-deobfuscation pass — recover IOCs hidden behind simple encodings.

The IOC extractor already peels recursive Base64. This module adds the two next-most-common
static-obfuscation layers seen in Android malware:

  * hex-encoded blobs  (``"68747470..."`` → ``http...``), and
  * single-byte XOR    (a constant key applied to a Base64/hex/raw blob).

PRECISION OVER RECALL — the hard part of XOR brute force is false positives, so this pass emits
ONLY high-confidence *structured* IOCs (Telegram/Discord/Firebase channel tokens and full
``http(s)`` URLs) discovered in the decoded output, each tagged with how it was recovered
(``decoded_from="xor:0x5a"``). Weak types (bare domains/emails/base64) are deliberately NOT
emitted from brute force — they would flood an examiner with coincidences. Work is bounded
(candidate count + length caps) so a hostile blob cannot cause a decode bomb.

Pure: stdlib + the extractor's compiled regexes. No androguard, no AI, no verdict.
"""
from __future__ import annotations

import binascii
import re
from itertools import islice

from app.pipeline.ioc_extractor import DISCORD_RE, FIREBASE_RE, TELEGRAM_RE, _b64_try_decode
from app.schemas import IOC

# high-precision recovery targets only (see module docstring)
_URL_STRONG_RE = re.compile(r"https?://[A-Za-z0-9.\-]{3,}\.[A-Za-z]{2,}[^\s\"'<>]*", re.IGNORECASE)

# candidate carving
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")
_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{24,}={0,2}(?![A-Za-z0-9+/=_\-])")

# defensive caps
_MAX_CANDIDATES = 60       # blobs examined per input
_MAX_BLOB_BYTES = 4096     # bytes fed to XOR brute per candidate
_PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def _printable_ratio(b: bytes) -> float:
    return sum(1 for x in b if x in _PRINTABLE) / len(b) if b else 0.0


def _scan_strong(text: str) -> list[tuple[str, str]]:
    """Return (type, value) for the high-precision IOC types present in ``text``."""
    hits: list[tuple[str, str]] = []
    for m in TELEGRAM_RE.finditer(text):
        hits.append(("telegram_token", m.group()))
    for m in DISCORD_RE.finditer(text):
        hits.append(("discord_webhook", m.group()))
    for m in FIREBASE_RE.finditer(text):
        hits.append(("firebase", m.group().rstrip(".,;:)]}\"'")))
    for m in _URL_STRONG_RE.finditer(text):
        hits.append(("url", m.group().rstrip(".,;:!?)]}\"'")))
    return hits


def _emit(hits: list[tuple[str, str]], prov: str, decoded_from: str, out: list[IOC], seen: set[tuple[str, str]]) -> None:
    for typ, val in hits:
        key = (typ, val)
        if key in seen:
            continue
        seen.add(key)
        out.append(IOC(type=typ, value=val, provenance=f"{prov} [deobfuscated]", decoded_from=decoded_from))


def _xor_brute(data: bytes) -> list[tuple[str, str, int]]:
    """Try every single-byte key; return (type, value, key) for strong hits. Bounded length."""
    data = data[:_MAX_BLOB_BYTES]
    found: list[tuple[str, str, int]] = []
    for key in range(1, 256):
        table = bytes(b ^ key for b in range(256))
        dec = data.translate(table)
        if _printable_ratio(dec) < 0.9:
            continue
        text = dec.decode("ascii", "ignore")
        # cheap prefilter before running the strong regexes
        low = text.lower()
        if "http" not in low and "bot" not in low and "webhook" not in low and "firebase" not in low:
            continue
        for typ, val in _scan_strong(text):
            found.append((typ, val, key))
    return found


def recover_hidden_iocs(text: str, provenance: str) -> list[IOC]:
    """Recover high-confidence IOCs hidden behind hex / single-byte-XOR encodings.

    Deterministic and bounded. Returns [] on empty input or when nothing strong is recovered.
    """
    if not text:
        return []
    out: list[IOC] = []
    seen: set[tuple[str, str]] = set()

    # --- hex blobs: decode -> if printable, scan for strong IOCs ---
    for m in islice(_HEX_RE.finditer(text), _MAX_CANDIDATES):
        blob = m.group()
        if len(blob) % 2:
            continue
        try:
            raw = binascii.unhexlify(blob)
        except (binascii.Error, ValueError):
            continue
        if _printable_ratio(raw) >= 0.9:
            _emit(_scan_strong(raw.decode("ascii", "ignore")), provenance, "hex", out, seen)
        else:
            for typ, val, key in _xor_brute(raw):
                _emit([(typ, val)], provenance, f"hex+xor:0x{key:02x}", out, seen)

    # --- base64/raw opaque blobs: XOR-brute the (decoded) bytes ---
    for m in islice(_BLOB_RE.finditer(text), _MAX_CANDIDATES):
        blob = m.group()
        raw = _b64_try_decode(blob)
        # (source-tag, bytes): the base64-decoded payload and the raw token bytes
        candidates: list[tuple[str, bytes]] = []
        if raw:
            candidates.append(("b64+xor", raw))
        candidates.append(("xor", blob.encode("ascii", "ignore")))
        for src, data in candidates:
            if not data:
                continue
            for typ, val, key in _xor_brute(data):
                _emit([(typ, val)], provenance, f"{src}:0x{key:02x}", out, seen)

    return out

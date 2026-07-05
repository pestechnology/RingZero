"""Deterministic regex IOC extraction with provenance — the static-side lead miner.

Takes a list of ``(text, provenance)`` pairs (dex strings, decoded manifest, asset blobs,
resource values, ``so:<lib>`` strings) and returns a deduped ``list[schemas.IOC]``. Every IOC
carries where it was found (``provenance``) and, if it was peeled out of an encoding layer,
what it was ``decoded_from``.

INVARIANTS (this module is inside the deterministic core — enforced by tests):
  * NO LLM / AI here. Pure regex + table lookups → reproducible, explainable, court-defensible.
  * Extraction is a LEAD, never a verdict: we emit *what* was found and *where*, never
    "malicious" / "clean" / "guilty". Judgement happens (deterministically) in the scorer.
  * Base64 blobs DECODE-AND-RECURSE: nested layers are peeled and children tagged
    ``decoded_from`` so an examiner can follow the chain (a Telegram token hidden under two
    base64 wraps is still surfaced).
  * Domains are public-suffix-validated (``publicsuffix2``, offline/bundled PSL) so
    ``file.png`` / ``MainActivity.java`` are not mistaken for hosts; the Android XML namespace
    noise (``android.com`` / ``schemas.android.com``) is dropped. Bare tokens that are actually
    reverse-DNS package/class paths (``android.widget.space``, ``java.lang.thread.run``) or code
    words wearing a colliding gTLD (``periodformat.day``, ``logo.data``) are rejected — a
    precision fix from real-APK calibration; a host inside a real URL is always trusted, so C2 on
    those gTLDs is still surfaced.
  * IPs are marked public vs RFC1918/loopback/link-local (scope recorded in ``provenance``); a
    dotted quad right after a version/build field name (``mavenVersion=2.3.26.97``) is a version,
    not a host, and is not emitted as an IPv4 — but a genuine IP in the same file still surfaces.
  * A generic (unprefixed) high-entropy token is an api-key LEAD only with a secret-like field name
    in front of it (``apiKey=…``); a bare blob is as likely SVG path data or a build string. Known
    provider keys (AWS/Google/GitHub/Stripe/Slack) are still matched context-free.

Honest caveat (do NOT contradict elsewhere): a plaintext Telegram token / api key in the
static set is a *bonus on an un-obfuscated sample* — secrets are the first thing a packer
encrypts, so an empty static side must NOT be read as "clean" (the dynamic hook is the
robust recovery path). ``static_extraction_yield`` downstream reflects this.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import math
import re
import warnings
from collections import Counter
from collections.abc import Iterable
from urllib.parse import urlsplit

import publicsuffix2

from app.schemas import IOC
from app.tracing import log_event, stage

__all__ = ["extract_iocs", "extract_from"]

# ---------------------------------------------------------------- tunables ---
MAX_DEPTH = 4                 # base64 recursion cap (defence against decode bombs)
_TRUNC_LEN = 240              # decoded_from provenance is truncated past this
_PRINTABLE_RATIO = 0.90       # bytes in this fraction printable => treat decoded blob as text
_APIKEY_MIN_ENTROPY = 3.5     # Shannon bits/char for the generic high-entropy api-key heuristic
_B64_OPAQUE_MIN_ENTROPY = 4.0
_B64_OPAQUE_MIN_LEN = 32

# Android XML-namespace noise: any host whose registrable domain is one of these is dropped.
# (schemas.android.com -> android.com, developer.android.com -> android.com, ...)
NOISE_REGISTRABLE = {"android.com"}

# Some source/native-lib/script file extensions collide with real (or stale) public suffixes
# the PSL knows (".java", ".so", ".sh", ".py", ...). In APK static strings a single-dotted
# token ending in one of these is overwhelmingly a *filename*, not a C2 host, so we refuse to
# treat it as a domain. (Deliberate context heuristic — costs the odd exotic-ccTLD site to
# avoid flooding an examiner with every decompiled source/asset filename.)
_NONDOMAIN_SUFFIXES = {"java", "so", "sh", "py"}

# --- precision heuristics added after real-APK calibration (a benign F-Droid app surfaced these
#     as false positives: package paths -> "domains", SVG path data -> "api keys", a FreeMarker
#     version number -> a "public IP"). All three are documented, recall-preserving trade-offs. ---
# A dotted token STARTING with a reverse-DNS root and having >=3 labels is a Java/Android package
# or class path (reverse-DNS), never a host: com.google.android.* / androidx.* / java.lang.* .
_REVERSE_DNS_ROOTS = {"com", "org", "net", "io", "android", "androidx", "java", "javax",
                      "kotlin", "kotlinx", "dalvik", "sun", "edu", "gov"}
# gTLDs that collide with common code / library / vCard field identifiers and are almost never the
# real TLD of a hardcoded host inside APK strings. Deliberately EXCLUDES app/dev/io/xyz/top/online/
# site/live/click/link/shop (genuinely used by real apps AND malware) to preserve C2 recall — a real
# C2 on one of those is still surfaced via a URL (host trusted) or when contacted at runtime.
_CODE_COLLIDING_TLDS = {"data", "save", "date", "day", "space", "name", "email", "photos",
                        "family", "country", "global", "style", "audio", "video", "menu"}
# A generic (unprefixed) high-entropy token is only an api-key LEAD when a secret-like field name
# precedes it — a bare high-entropy blob is just as likely SVG path data / a build string / a hash.
# (Known-provider keys — AWS/Google/GitHub/Stripe/Slack — are still matched context-free above.)
_SECRET_CTX_RE = re.compile(
    r"(?i)(?:secret|api[_\-]?key|apikey|access[_\-]?key|client[_\-]?secret|private[_\-]?key|"
    r"token|password|passwd|pwd|auth|bearer|credential|session[_\-]?id)s?\b[\s=:\"'>_\-]{0,6}$"
)
# A dotted quad sitting right after a version/build FIELD NAME is a version string, not an IPv4 host
# (FreeMarker's version.properties yielded "2.3.26.97"). Keyed on the preceding field name — precise,
# so a genuine hardcoded IP in a version-named file (c2host=45.66.77.88) still surfaces. Bare "ver"
# is excluded so it cannot match inside "server=" / "driver=".
_VERSION_CTX_RE = re.compile(
    r"(?i)(?:version|release|revision|sdk[_ ]?int|build)\w*\s*[=:._\-\"']{0,3}\s*$"
)

_PRINTABLE_BYTES = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}

# ---------------------------------------------------------------- patterns ---
# Structured / high-precision (may legitimately live INSIDE a URL; extracted anyway).
DISCORD_RE = re.compile(
    r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+",
    re.IGNORECASE,
)
FIREBASE_RE = re.compile(
    r"(?<![A-Za-z0-9._\-])(?:https?://)?[A-Za-z0-9._\-]{1,255}\.(?:firebaseio\.com|firebasedatabase\.app|firebaseapp\.com)"
    r"(?:/[^\s\"'<>]*)?"
    r"|https?://fcm\.googleapis\.com/[^\s\"'<>]*",
    re.IGNORECASE,
)
TELEGRAM_RE = re.compile(r"(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{4,}(?:\.[A-Za-z0-9_\-]+)?")
ETH_RE = re.compile(r"(?<![0-9A-Za-z])0x[a-fA-F0-9]{40}(?![0-9A-Fa-f])")
BTC_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"[13][1-9A-HJ-NP-Za-km-z]{25,34}"        # base58 P2PKH / P2SH
    r"|bc1[02-9ac-hj-np-z]{11,71}"            # bech32 / bech32m segwit
    r")(?![A-Za-z0-9])"
)
KNOWN_APIKEY_RE = re.compile(
    r"AKIA[0-9A-Z]{16}"                        # AWS access-key id
    r"|AIza[0-9A-Za-z_\-]{35}"                 # Google api key
    r"|gh[pousr]_[0-9A-Za-z]{36}"             # GitHub token family
    r"|sk_live_[0-9A-Za-z]{16,}"              # Stripe secret
    r"|pk_live_[0-9A-Za-z]{16,}"
    r"|xox[baprs]-[0-9A-Za-z\-]{10,}"         # Slack
)
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}"
    r"(?![A-Za-z0-9.\-])"
)

# Container.
URL_RE = re.compile(r"(?:https?|ftps?|wss?)://[^\s\"'<>)\]}\\]+", re.IGNORECASE)

# Generic (respect already-claimed spans so they don't nibble the structured hits).
DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9.\-@/])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
    r"(?![A-Za-z0-9\-])"
)
IPV4_RE = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
)
_IPV6_BODY = (
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}:(?:\d{1,3}\.){3}\d{1,3}"
    r"|::(?:[fF]{4}(?::0{1,4})?:)?(?:\d{1,3}\.){3}\d{1,3}"
)
# Boundaries reject an adjacent alphanumeric so C++ scope-resolution ("std::vector" -> "d::")
# and similar text artefacts don't masquerade as single-hextet IPv6 addresses.
IPV6_RE = re.compile(r"(?<![0-9A-Za-z:.])(?:" + _IPV6_BODY + r")(?![0-9A-Za-z:.])")
E164_RE = re.compile(r"(?<![\w+])\+[1-9]\d{7,14}(?!\d)")
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{16,}={0,2}(?![A-Za-z0-9+/=_\-])")
GENERIC_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{24,128}={0,2}(?![A-Za-z0-9+/=_\-])"
)


# ------------------------------------------------------------- small helpers -
def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def _printable_ratio(b: bytes) -> float:
    return sum(1 for x in b if x in _PRINTABLE_BYTES) / len(b) if b else 0.0


def _trunc(s: str) -> str:
    return s if len(s) <= _TRUNC_LEN else s[:_TRUNC_LEN] + "…"


def _get_tld(host: str) -> str | None:
    """Public suffix (strict) via the bundled PSL, or None if the TLD is unknown."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return publicsuffix2.get_tld(host, strict=True)
    except Exception:
        return None


def _registrable(host: str) -> str | None:
    tld = _get_tld(host)
    if not tld:
        return None
    if host == tld:
        return host
    prefix = host[: -(len(tld) + 1)]           # strip the trailing ".<tld>"
    label = prefix.rsplit(".", 1)[-1]
    return f"{label}.{tld}" if label else tld


def _is_valid_domain(host: str) -> bool:
    if not host or "." not in host or len(host) > 253:
        return False
    tld = _get_tld(host)
    return tld is not None and tld not in _NONDOMAIN_SUFFIXES


def _looks_like_code_identifier(host: str) -> bool:
    """A bare dotted token that is really a Java/Android package/class path or a code word wearing
    a gTLD hat (``android.widget.space``, ``periodformat.day``, ``logo.data``) — not a host.
    Applied ONLY to bare tokens; a host parsed out of a real URL is always trusted."""
    labels = host.split(".")
    if len(labels) >= 3 and labels[0] in _REVERSE_DNS_ROOTS:
        return True
    return labels[-1] in _CODE_COLLIDING_TLDS


def _has_secret_context(text: str, start: int) -> bool:
    """True if a secret-like field name immediately precedes a generic high-entropy token."""
    return bool(_SECRET_CTX_RE.search(text[max(0, start - 48):start]))


def _is_versiony(text: str, start: int) -> bool:
    """True if a dotted number sits right after a version/build field name (a version, not an IP)."""
    return bool(_VERSION_CTX_RE.search(text[max(0, start - 32):start]))


def _in_comment_line(text: str, start: int) -> bool:
    """True if `start` is on a #/// /* comment line — documentation/boilerplate (license headers,
    version-format example tables), not a live indicator. Compiled DEX carries no comments, so this
    only affects text assets/manifests, where a dotted quad or URL in a comment is almost always an
    example. Applied to the generic domain/url/ipv4 surfaces only (structured tokens still fire)."""
    line_start = text.rfind("\n", 0, start) + 1
    lead = text[line_start:start].lstrip()
    return lead.startswith(("#", "//", "/*", "*"))


def _is_noise_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    return _registrable(h) in NOISE_REGISTRABLE


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _ip_scope(value: str) -> str:
    a = ipaddress.ip_address(value)
    if a.is_loopback:
        return "loopback"
    if a.is_link_local:
        return "link_local"
    if a.is_private:
        return "private"
    if a.is_reserved or a.is_multicast or a.is_unspecified:
        return "reserved"
    return "public"


def _b64_try_decode(blob: str) -> bytes | None:
    core = blob.strip().rstrip("=")
    if len(core) < 16 or len(core) % 4 == 1:
        return None
    candidate = core + "=" * ((-len(core)) % 4)
    urlsafe = ("-" in core) or ("_" in core)
    try:
        return base64.urlsafe_b64decode(candidate) if urlsafe else base64.b64decode(candidate)
    except (binascii.Error, ValueError):
        try:
            return base64.b64decode(candidate)
        except (binascii.Error, ValueError):
            return None


# ---------------------------------------------------------- span bookkeeping -
def _overlaps(claimed: list[tuple[int, int]], s: int, e: int) -> bool:
    return any(s < ce and cs < e for cs, ce in claimed)


def _covered(claimed: list[tuple[int, int]], s: int, e: int) -> bool:
    """True if (s, e) is fully contained in a single already-claimed span."""
    return any(cs <= s and e <= ce for cs, ce in claimed)


# ------------------------------------------------------------- host classify -
def _classify_host(host: str | None, prov: str, decoded_from: str | None) -> IOC | None:
    """Turn a bare authority (from a URL or standalone) into a domain/ipv4/ipv6 IOC."""
    if not host:
        return None
    host = host.strip().strip("[]").rstrip(".").lower()
    if not host:
        return None
    if _is_ip(host):
        kind = "ipv6" if ":" in host else "ipv4"
        return IOC(type=kind, value=host, provenance=_with_tag(prov, f"scope={_ip_scope(host)}"),
                   decoded_from=decoded_from)
    if _is_noise_host(host) or not _is_valid_domain(host):
        return None
    return IOC(type="domain", value=host, provenance=prov, decoded_from=decoded_from)


def _with_tag(prov: str, tag: str) -> str:
    return f"{prov} [{tag}]"


def _apikey_provider(tok: str) -> str:
    for prefix, name in (("AKIA", "aws"), ("AIza", "google"), ("gh", "github"),
                         ("sk_live", "stripe"), ("pk_live", "stripe"), ("xox", "slack")):
        if tok.startswith(prefix):
            return name
    return "generic"


def _looks_like_secret(tok: str) -> bool:
    if not 24 <= len(tok) <= 128:
        return False
    if re.fullmatch(r"[0-9a-fA-F]+", tok):        # pure hex -> a hash, not a key: skip noise
        return False
    if not (any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)):
        return False
    return _shannon_entropy(tok) >= _APIKEY_MIN_ENTROPY


# ------------------------------------------------------------- core recursion -
def _extract(text: str, prov: str, decoded_from: str | None,
             depth: int, out: list[IOC], seen: frozenset[str]) -> None:
    if not text:
        return
    claimed: list[tuple[int, int]] = []

    def emit(typ: str, value: str, s: int, e: int, *, tag: str | None = None) -> None:
        out.append(IOC(type=typ, value=value,
                       provenance=_with_tag(prov, tag) if tag else prov, decoded_from=decoded_from))
        claimed.append((s, e))

    # --- structured / high-precision (claim, but do not suppress each other or URLs) ---
    for m in DISCORD_RE.finditer(text):
        emit("discord_webhook", m.group(), *m.span())
    for m in FIREBASE_RE.finditer(text):
        emit("firebase", m.group().rstrip(".,;:)]}\"'"), *m.span())
    for m in TELEGRAM_RE.finditer(text):
        emit("telegram_token", m.group(), *m.span())
    for m in JWT_RE.finditer(text):
        emit("jwt", m.group(), *m.span())
    for m in ETH_RE.finditer(text):
        emit("wallet_eth", m.group(), *m.span())
    for m in BTC_RE.finditer(text):
        emit("wallet_btc", m.group(), *m.span())
    for m in KNOWN_APIKEY_RE.finditer(text):
        emit("apikey", m.group(), *m.span(), tag=f"key={_apikey_provider(m.group())}")
    for m in EMAIL_RE.finditer(text):
        addr = m.group()
        domain = addr.rsplit("@", 1)[-1]
        if _is_valid_domain(domain) and not _is_noise_host(domain):
            emit("email", addr, *m.span())

    # --- URL container (emit unless a discord/firebase claim already covers it) ---
    for m in URL_RE.finditer(text):
        s, e = m.span()
        if _covered(claimed, s, e) or _in_comment_line(text, s):
            continue
        raw = m.group().rstrip(".,;:!?)]}\"'")
        host = None
        try:
            host = urlsplit(raw).hostname
        except ValueError:
            host = None
        claimed.append((s, e))
        if host and _is_noise_host(host):
            continue                              # drop android XML-namespace URLs
        out.append(IOC(type="url", value=raw, provenance=prov, decoded_from=decoded_from))
        host_ioc = _classify_host(host, prov, decoded_from)
        if host_ioc is not None:
            out.append(host_ioc)

    # --- generic network IOCs (respect claimed spans) ---
    for m in DOMAIN_RE.finditer(text):
        s, e = m.span()
        if _overlaps(claimed, s, e) or _in_comment_line(text, s):
            continue
        host = m.group().rstrip(".").lower()
        claimed.append((s, e))
        if _is_noise_host(host) or not _is_valid_domain(host) or _looks_like_code_identifier(host):
            continue
        out.append(IOC(type="domain", value=host, provenance=prov, decoded_from=decoded_from))
    for m in IPV4_RE.finditer(text):
        s, e = m.span()
        if _overlaps(claimed, s, e) or not _is_ip(m.group()):
            continue
        if _is_versiony(text, s) or _in_comment_line(text, s):  # version field / comment example
            continue
        emit("ipv4", m.group(), s, e, tag=f"scope={_ip_scope(m.group())}")
    for m in IPV6_RE.finditer(text):
        s, e = m.span()
        cand = m.group()
        if _overlaps(claimed, s, e):
            continue
        if ":" not in cand or not any(c in "0123456789abcdefABCDEF" for c in cand):
            continue                              # guard against a bare "::" false positive
        if not _is_ip(cand) or ipaddress.ip_address(cand).is_unspecified:
            continue
        emit("ipv6", cand, s, e, tag=f"scope={_ip_scope(cand)}")
    for m in E164_RE.finditer(text):
        s, e = m.span()
        if _overlaps(claimed, s, e):
            continue
        emit("phone", m.group(), s, e)

    # --- base64 blobs: decode and recurse (respect claimed spans) ---
    for m in B64_RE.finditer(text):
        s, e = m.span()
        if _overlaps(claimed, s, e):
            continue
        blob = m.group()
        raw = _b64_try_decode(blob)
        if raw is None:
            continue
        if _printable_ratio(raw) >= _PRINTABLE_RATIO:
            decoded = raw.decode("utf-8", "replace")
            claimed.append((s, e))
            if decoded in seen:                   # loop guard
                continue
            before = len(out)
            if depth < MAX_DEPTH:
                _extract(decoded, prov, _trunc(blob), depth + 1, out, seen | {decoded})
            if len(out) > before or len(blob.rstrip("=")) >= 24:
                out.append(IOC(type="base64", value=blob, provenance=prov,
                               decoded_from=decoded_from))
        elif (len(blob.rstrip("=")) >= _B64_OPAQUE_MIN_LEN
              and not re.fullmatch(r"[0-9a-fA-F]+", blob)
              and _shannon_entropy(blob) >= _B64_OPAQUE_MIN_ENTROPY):
            emit("base64", blob, s, e, tag="opaque/high-entropy")

    # --- generic high-entropy api keys (last; respect everything already claimed) ---
    for m in GENERIC_SECRET_RE.finditer(text):
        s, e = m.span()
        if _overlaps(claimed, s, e):
            continue
        tok = m.group().rstrip("=")
        if _looks_like_secret(tok) and _has_secret_context(text, s):
            emit("apikey", tok, s, e, tag="key=generic-high-entropy")


# --------------------------------------------------------------- public API --
def _dedupe(iocs: list[IOC]) -> list[IOC]:
    seen: set[tuple] = set()
    uniq: list[IOC] = []
    for ioc in iocs:
        key = (ioc.type, ioc.value, ioc.provenance, ioc.decoded_from)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(ioc)
    uniq.sort(key=lambda i: (i.type, i.value, i.provenance, i.decoded_from or ""))
    return uniq


def extract_iocs(inputs: Iterable[tuple[str, str]]) -> list[IOC]:
    """Extract IOCs from ``(text, provenance)`` pairs. Deterministic, deduped, sorted.

    Hostile input is contained: a failure parsing one pair is logged and skipped, never
    raised, so a single malformed string cannot abort static extraction.
    """
    with stage("ioc_extractor"):
        out: list[IOC] = []
        pairs = 0
        for text, prov in inputs:
            pairs += 1
            try:
                _extract(text or "", prov or "?", None, 0, out, frozenset())
            except Exception as exc:                       # defensive: keep going
                log_event("ioc_extractor", "extract_failed", provenance=prov, error=repr(exc))
        result = _dedupe(out)
        by_type = Counter(i.type for i in result)
        log_event("ioc_extractor", "extracted", inputs=pairs, iocs=len(result),
                  by_type=dict(by_type))
        return result


def extract_from(text: str, provenance: str) -> list[IOC]:
    """Convenience wrapper for a single ``(text, provenance)`` pair."""
    return extract_iocs([(text, provenance)])

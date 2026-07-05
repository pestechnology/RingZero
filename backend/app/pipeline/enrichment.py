"""Offline-first enrichment: IP→ASN reputation, threat-feed reputation, eTLD+1 DGA shape.

This is a *supporting* signal source for the deterministic scorer — never the decider.
`c2_scorer.score(..., enrich=client)` calls `client.bad_asn(ip)`; `reputation()` / `dga_score()`
are available to the enrichment stage and future scorer corroboration.

INVARIANTS (enforced by tests + honesty lints):
  * NO LLM / AI here. Pure code + threat-feed HTTP → reproducible + explainable.
  * ABSTAIN, don't guess. Offline, no API key, or a network error => NEUTRAL/None.
    "Not in any DB" is **neutral, never a clean bill of health** (absence ≠ benign).
    "Endpoint never seen" is NEUTRAL, not positive — novelty is not malice.
  * DGA is computed on the **eTLD+1** (registrable domain) with CDN/cloud suppression and is
    **weak / supporting only** — structurally never a standalone confirmation (no passive-DNS
    here to confirm registration age / prevalence).
  * IP→ASN is **license-clean**: we never bundle GeoLite2. A deployer wires MaxMind
    (geoipupdate) or an RIR dataset as an injected `asn_resolver`; absent that, we abstain.
  * The bundled bad-ASN seed and demo-seed blocklist are **non-authoritative / demo-only** and
    are never presented as general threat detection.
"""
from __future__ import annotations

import ipaddress
import math
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache

import httpx
from publicsuffix2 import get_sld, get_tld

from app.config import Settings, get_settings
from app.tracing import log_event, stage

__all__ = [
    "BadAsn",
    "DgaScore",
    "EnrichmentClient",
    "Reputation",
    "get_enrichment_client",
]

# reputation verdicts — deliberately NOT "clean"/"benign"/"malicious"/"guilty".
LISTED = "LISTED"          # indicator appears on a queried threat feed (factual, source-tagged)
SUSPICIOUS = "SUSPICIOUS"  # weak/partial signal (e.g. a few VT engines) — supporting only
NEUTRAL = "NEUTRAL"        # no data / not listed / abstained — the safe default

_THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
_VT_BASE = "https://www.virustotal.com/api/v3"
_HTTP_TIMEOUT = 6.0
_USER_AGENT = "cidecode-enrichment/0.1 (offline-first; abstains without keys)"

_DGA_THRESHOLD = 0.50      # >= => label reads "likely algorithmic" — still SUPPORTING only
_VOWELS = frozenset("aeiou")

# CDN / cloud / SaaS infra whose left-most labels are legitimately random (distribution IDs,
# bucket hashes, tenant slugs). Suppress DGA there or every CDN edge looks algorithmic.
_CDN_SUPPRESS_SUFFIXES: tuple[str, ...] = (
    "cloudfront.net", "akamai.net", "akamaized.net", "akamaiedge.net", "edgekey.net",
    "edgesuite.net", "fastly.net", "fastlylb.net", "cloudflare.net", "cdn.cloudflare.net",
    "azureedge.net", "azurefd.net", "azurewebsites.net", "windows.net", "trafficmanager.net",
    "amazonaws.com", "awsstatic.com", "cloudfunctions.net", "appspot.com", "run.app",
    "googleapis.com", "gstatic.com", "googleusercontent.com", "1e100.net", "gvt1.com",
    "herokuapp.com", "firebaseio.com", "firebaseapp.com", "web.app", "b-cdn.net",
    "jsdelivr.net", "unpkg.com", "fbcdn.net", "cdninstagram.com", "digitaloceanspaces.com",
)

# Illustrative, NON-AUTHORITATIVE seed. AS64512 is an RFC 5398/6996 documentation/private-use
# ASN — a deliberate placeholder so we never accuse a real network. Production overrides this
# with a maintained IP→ASN reputation feed via the `bad_asns=` constructor argument.
_BUNDLED_BAD_ASNS: dict[int, dict[str, str]] = {
    64512: {
        "org": "EXAMPLE-DOC (RFC5398 documentation ASN — illustrative placeholder)",
        "category": "documentation-placeholder",
        "source": "bundled-seed (non-authoritative)",
    },
}

# Demo-only C2 indicators (self-owned hero-app infrastructure). OPT-IN via `include_demo_seed`
# and always tagged "demo-seed" so it is NEVER presented as general threat detection.
_DEMO_SEED_INDICATORS: dict[str, str] = {
    "mock-c2.demo.internal": "demo/mock-c2 (self-owned)",
}


# ============================================================= result types ===
@dataclass(frozen=True)
class Reputation:
    """Reputation of one host/IP. `abstained=True` means we had no data — a NEUTRAL, not a pass."""
    indicator: str
    kind: str                                 # ipv4 | ipv6 | domain | invalid
    verdict: str = NEUTRAL                     # LISTED | SUSPICIOUS | NEUTRAL
    score: float = 0.0                         # 0..1 supporting strength; 0.0 when neutral
    abstained: bool = True                     # no source / offline / error => neutral, not clean
    sources: tuple[str, ...] = ()              # feeds actually queried
    reasons: tuple[str, ...] = ()

    @property
    def is_listed(self) -> bool:
        return self.verdict == LISTED

    @property
    def is_neutral(self) -> bool:
        return self.verdict == NEUTRAL


@dataclass(frozen=True)
class BadAsn:
    """A bad-ASN hit. Stringifies as `AS<n> (<org>)` for the scorer's `f"bad ASN {bad}"`."""
    asn: int
    org: str = ""
    category: str = "cited-in-abuse-research"
    country: str | None = None
    source: str = "bundled-seed (non-authoritative)"

    def __str__(self) -> str:
        return f"AS{self.asn}" + (f" ({self.org})" if self.org else "")


@dataclass(frozen=True)
class DgaScore:
    """eTLD+1 domain-generation-algorithm *shape*. Structurally SUPPORTING-only."""
    host: str
    registrable: str = ""
    label: str = ""
    score: float = 0.0                         # 0..1 local shape strength
    likely_algorithmic: bool = False
    supporting_only: bool = True               # never a standalone confirmation
    suppressed: bool = False                   # CDN/cloud infra — random labels expected
    passive_dns_confirmed: bool = False        # offline: cannot confirm registration age/prevalence
    reason: str = ""


@dataclass(frozen=True)
class _SourceResult:
    """One feed's contribution to a reputation lookup."""
    source: str
    listed: bool = False
    suspicious: bool = False
    strength: float = 0.0
    detail: str = ""
    ok: bool = True                            # False => the source was unreachable (abstain)


# =============================================================== helpers ======
def _canonical_host(raw: str | None) -> str:
    """Lowercase host with scheme/path/port/userinfo stripped. Preserves IPv6 literals."""
    v = (raw or "").strip().lower()
    if not v:
        return ""
    for pre in ("https://", "http://", "wss://", "ws://", "tcp://", "udp://"):
        if v.startswith(pre):
            v = v[len(pre):]
            break
    v = v.split("/", 1)[0].split("?", 1)[0]
    if "@" in v:
        v = v.rsplit("@", 1)[1]
    if v.startswith("["):                       # [::1]:443 bracketed IPv6
        return v[1:].split("]", 1)[0]
    if v.count(":") == 1:                        # host:port (single colon => not IPv6)
        host, _, port = v.partition(":")
        if port.isdigit():
            v = host
    return v.strip(".")


def _classify_indicator(raw: str | None) -> tuple[str, str]:
    """Return (canonical, kind) with kind in {ipv4, ipv6, domain, invalid}."""
    host = _canonical_host(raw)
    if not host:
        return "", "invalid"
    try:
        ip = ipaddress.ip_address(host)
        return host, ("ipv6" if ip.version == 6 else "ipv4")
    except ValueError:
        pass
    if "." in host and " " not in host:
        return host, "domain"
    return host, "invalid"


def _registrable_label(host: str) -> tuple[str, str]:
    """(eTLD+1 registrable domain, its left-most label) via the offline public-suffix list."""
    reg = (get_sld(host) or host).lower()
    suffix = (get_tld(host) or "").lower()
    if suffix and reg.endswith("." + suffix):
        label = reg[: -(len(suffix) + 1)]
    else:
        label = reg.split(".", 1)[0]
    return reg, label


def _looks_like_cdn(host: str, registrable: str) -> bool:
    h = host.lower()
    return any(h == s or h.endswith("." + s) for s in _CDN_SUPPRESS_SUFFIXES)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def _longest_consonant_run(s: str) -> int:
    best = cur = 0
    for ch in s:
        if ch.isalpha() and ch not in _VOWELS:
            cur += 1
            best = max(best, cur)
        else:
            cur = 0
    return best


def _dga_label_score(label: str) -> float:
    """Deterministic 0..1 'algorithmic shape' score of a registrable label. Weak/supporting."""
    lbl = label.lower()
    n = len(lbl)
    if n < 7:                                   # short labels are too ambiguous to flag
        return 0.0
    letters = [c for c in lbl if c.isalpha()]
    ent_f = max(0.0, min(1.0, (_shannon_entropy(lbl) - 2.6) / 1.7))
    length_f = min(1.0, (n - 6) / 12)
    digit_f = min(1.0, (sum(c.isdigit() for c in lbl) / n) / 0.5)
    vowel_ratio = (sum(c in _VOWELS for c in letters) / len(letters)) if letters else 0.0
    vowel_f = max(0.0, (0.30 - vowel_ratio) / 0.30) if vowel_ratio < 0.30 else 0.0
    run_f = min(1.0, max(0.0, (_longest_consonant_run(lbl) - 4) / 4))
    score = 0.42 * ent_f + 0.20 * length_f + 0.16 * digit_f + 0.12 * vowel_f + 0.10 * run_f
    return round(min(1.0, score), 3)


# ============================================================== the client ====
class EnrichmentClient:
    """Offline-first enrichment. Every method degrades to NEUTRAL/None without keys or network."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        http_client: httpx.Client | None = None,
        asn_resolver: Callable[[str], int | None] | None = None,
        bad_asns: dict[int, dict[str, str]] | None = None,
        include_demo_seed: bool = False,
        online: bool | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._online = self._settings.enrich_online if online is None else online
        self._http = http_client
        self._owns_http = False
        # A deployer wires MaxMind (geoipupdate) / RIR data here; absent it we abstain.
        self._asn_resolver = asn_resolver
        self._bad_asns = _BUNDLED_BAD_ASNS if bad_asns is None else bad_asns
        self._include_demo_seed = include_demo_seed
        self._rep_cache: dict[str, Reputation] = {}
        self._asn_cache: dict[str, BadAsn | None] = {}
        self._dga_cache: dict[str, DgaScore] = {}
        log_event(
            "enrichment", "configured",
            online=self._online,
            vt=self._settings.has_vt,
            abusech=self._settings.has_abusech,
            maxmind_key=self._settings.has_maxmind,
            asn_resolver=self._asn_resolver is not None,
            demo_seed=self._include_demo_seed,
        )
        if self._settings.has_maxmind and self._asn_resolver is None:
            log_event("enrichment", "asn_source_unwired",
                      note="MaxMind key present but no reader/DB wired — IP→ASN will abstain")

    # -- lifecycle ----------------------------------------------------------
    def _client(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client(timeout=_HTTP_TIMEOUT, headers={"User-Agent": _USER_AGENT})
            self._owns_http = True
        return self._http

    def close(self) -> None:
        if self._owns_http and self._http is not None:
            self._http.close()
        self._http = None
        self._owns_http = False

    def __enter__(self) -> EnrichmentClient:
        return self

    def __exit__(self, *exc: object) -> bool:
        self.close()
        return False

    # -- reputation ---------------------------------------------------------
    def reputation(self, indicator: str) -> Reputation:
        """Domain/IP reputation from configured feeds. Abstains (NEUTRAL) offline or without keys."""
        host, kind = _classify_indicator(indicator)
        cache_key = f"{kind}:{host}"
        if cache_key in self._rep_cache:
            return self._rep_cache[cache_key]

        with stage("enrichment", op="reputation", indicator=host or str(indicator)):
            rep = self._reputation(indicator, host, kind)
            self._rep_cache[cache_key] = rep
            log_event("enrichment", "reputation",
                      indicator=rep.indicator, verdict=rep.verdict,
                      abstained=rep.abstained, sources=list(rep.sources))
            return rep

    def _reputation(self, indicator: str, host: str, kind: str) -> Reputation:
        if kind == "invalid":
            return Reputation(indicator=str(indicator), kind=kind, abstained=True,
                              reasons=("unparseable indicator — abstained",))
        if not self._online:
            return Reputation(indicator=host, kind=kind, abstained=True,
                              reasons=("offline / enrichment disabled — abstained; "
                                       "absence of data is neutral, not a clean bill",))

        results: list[_SourceResult] = []
        if self._include_demo_seed and host in _DEMO_SEED_INDICATORS:
            results.append(_SourceResult(
                source="demo-seed (NOT general detection)", listed=True, strength=1.0,
                detail=f"matches DEMO SEED {_DEMO_SEED_INDICATORS[host]} — self-owned; "
                       "excluded from general threat detection",
            ))
        if self._settings.has_abusech:
            results.append(self._safe_query(self._query_threatfox, host))
        if self._settings.has_vt:
            results.append(self._safe_query(lambda h: self._query_vt(h, kind), host))

        queried = [r for r in results if r.ok]
        listed = [r for r in queried if r.listed]
        suspicious = [r for r in queried if r.suspicious]
        sources = tuple(r.source for r in queried)
        reasons = tuple(r.detail for r in results if r.detail)

        if listed:
            return Reputation(indicator=host, kind=kind, verdict=LISTED,
                              score=max(r.strength for r in listed), abstained=False,
                              sources=sources, reasons=reasons)
        if suspicious:
            return Reputation(indicator=host, kind=kind, verdict=SUSPICIOUS,
                              score=max(r.strength for r in suspicious), abstained=False,
                              sources=sources, reasons=reasons)
        if queried:                              # we asked, nothing listed it
            return Reputation(
                indicator=host, kind=kind, verdict=NEUTRAL, score=0.0, abstained=False,
                sources=sources,
                reasons=reasons + ("not present on queried feeds — absence of a listing is "
                                   "neutral, never a clean bill",),
            )
        return Reputation(indicator=host, kind=kind, verdict=NEUTRAL, abstained=True,
                          reasons=("no reputation source configured — abstained",))

    def _safe_query(self, fn: Callable[[str], _SourceResult], host: str) -> _SourceResult:
        try:
            return fn(host)
        except Exception as exc:                 # network/parse failure => abstain, never crash
            log_event("enrichment", "source_error", host=host, error=repr(exc))
            return _SourceResult(source="unavailable", ok=False,
                                 detail=f"source unavailable: {exc!r}")

    def _query_threatfox(self, host: str) -> _SourceResult:
        resp = self._client().post(
            _THREATFOX_URL,
            json={"query": "search_ioc", "search_term": host},
            headers={"Auth-Key": self._settings.abusech_auth_key or ""},
        )
        resp.raise_for_status()
        data = resp.json() or {}
        rows = data.get("data")
        if data.get("query_status") == "ok" and isinstance(rows, list) and rows:
            first = rows[0] if isinstance(rows[0], dict) else {}
            malware = first.get("malware_printable") or first.get("malware") or "unknown"
            threat = first.get("threat_type") or ""
            return _SourceResult(source="abuse.ch/ThreatFox", listed=True, strength=1.0,
                                 detail=f"ThreatFox: {threat} {malware}".strip())
        return _SourceResult(source="abuse.ch/ThreatFox", detail="ThreatFox: no record")

    def _query_vt(self, host: str, kind: str) -> _SourceResult:
        path = "ip_addresses" if kind in ("ipv4", "ipv6") else "domains"
        resp = self._client().get(
            f"{_VT_BASE}/{path}/{host}",
            headers={"x-apikey": self._settings.vt_api_key or ""},
        )
        if resp.status_code == 404:
            return _SourceResult(source="VirusTotal", detail="VT: no record")
        resp.raise_for_status()
        attrs = (((resp.json() or {}).get("data") or {}).get("attributes") or {})
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        if malicious > 0:
            return _SourceResult(source="VirusTotal", listed=True, strength=1.0,
                                 detail=f"VT: {malicious} engines flagged")
        if suspicious > 0:
            return _SourceResult(source="VirusTotal", suspicious=True, strength=0.5,
                                 detail=f"VT: {suspicious} engines suspicious")
        return _SourceResult(source="VirusTotal",
                             detail="VT: no engine detections (absence ≠ benign)")

    # -- IP → ASN badness ---------------------------------------------------
    def bad_asn(self, ip: str | None) -> BadAsn | None:
        """Return a BadAsn if `ip` resolves to a seeded bad ASN, else None (abstain/neutral)."""
        key = (ip or "").strip()
        if not key:
            return None
        if key in self._asn_cache:
            return self._asn_cache[key]
        hit = self._lookup_bad_asn(key)
        self._asn_cache[key] = hit
        return hit

    def _lookup_bad_asn(self, ip: str) -> BadAsn | None:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return None
        asn = self._resolve_asn(ip)
        if asn is None:                          # no IP→ASN source => abstain, not "good"
            log_event("enrichment", "bad_asn_abstain", ip=ip,
                      reason="no IP→ASN source wired (MaxMind/geoipupdate or RIR set)")
            return None
        info = self._bad_asns.get(asn)
        if not info:                             # resolved, not on the bad list => neutral
            return None
        hit = BadAsn(
            asn=asn,
            org=info.get("org", ""),
            category=info.get("category", "cited-in-abuse-research"),
            country=info.get("country"),
            source=info.get("source", "bundled-seed (non-authoritative)"),
        )
        log_event("enrichment", "bad_asn_hit", ip=ip, asn=asn, category=hit.category)
        return hit

    def _resolve_asn(self, ip: str) -> int | None:
        if self._asn_resolver is None:
            return None
        try:
            return self._asn_resolver(ip)
        except Exception as exc:                 # resolver failure => abstain, never crash
            log_event("enrichment", "asn_resolver_error", ip=ip, error=repr(exc))
            return None

    # -- DGA shape (eTLD+1) --------------------------------------------------
    def dga_score(self, host: str | None) -> DgaScore:
        """Local, deterministic DGA *shape* on the eTLD+1. SUPPORTING-only; suppresses CDNs."""
        cache_key = (host or "").strip().lower()
        if cache_key in self._dga_cache:
            return self._dga_cache[cache_key]
        result = self._compute_dga(host)
        self._dga_cache[cache_key] = result
        log_event("enrichment", "dga", host=result.host, score=result.score,
                  suppressed=result.suppressed, likely=result.likely_algorithmic)
        return result

    def _compute_dga(self, raw: str | None) -> DgaScore:
        host = _canonical_host(raw)
        if not host:
            return DgaScore(host="", reason="empty/invalid host — neutral")
        try:
            ipaddress.ip_address(host)
            return DgaScore(host=host, reason="literal IP, not a domain — DGA N/A")
        except ValueError:
            pass
        registrable, label = _registrable_label(host)
        if _looks_like_cdn(host, registrable):
            return DgaScore(host=host, registrable=registrable, label=label, suppressed=True,
                            reason="known CDN/cloud infra — random-looking labels are expected")
        score = _dga_label_score(label)
        likely = score >= _DGA_THRESHOLD
        reason = (
            "high-entropy / non-linguistic label — SUPPORTING signal only; not confirmed "
            "without passive-DNS or registration-age data"
            if likely else "label shape unremarkable — neutral"
        )
        return DgaScore(host=host, registrable=registrable, label=label, score=score,
                        likely_algorithmic=likely, supporting_only=True,
                        passive_dns_confirmed=False, reason=reason)


@lru_cache
def get_enrichment_client() -> EnrichmentClient:
    """Process-wide default client (online per settings, no demo seed, no ASN resolver)."""
    return EnrichmentClient()

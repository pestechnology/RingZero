"""Enrichment tests — offline-first abstention, mocked feeds (NO real network), honesty guards.

Every httpx interaction goes through an injected `httpx.MockTransport`; the offline paths assert
the transport is never touched. The through-line: "not in any DB" is NEUTRAL, never a clean bill.
"""
from __future__ import annotations

from pathlib import Path

import httpx

from app.config import Settings
from app.pipeline import c2_scorer
from app.pipeline.enrichment import (
    LISTED,
    NEUTRAL,
    SUSPICIOUS,
    BadAsn,
    EnrichmentClient,
    Reputation,
    get_enrichment_client,
)
from app.schemas import (
    BehaviorEvent,
    BehaviorReport,
    EventCategory,
    EventSource,
    EvidenceLine,
    NetInfo,
    RunMeta,
)

MODULE_SRC = Path(c2_scorer.__file__).parent / "enrichment.py"


# ------------------------------------------------------------------ helpers ---
def mk_settings(**overrides: object) -> Settings:
    """Hermetic settings: ignore the real .env, keys off unless explicitly supplied."""
    base: dict[str, object] = {
        "enrich_online": True,
        "abusech_auth_key": None,
        "vt_api_key": None,
        "maxmind_license_key": None,
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


class Recorder:
    """Wraps a responder and records the requests the client actually sent."""

    def __init__(self, responder):
        self.requests: list[httpx.Request] = []
        self._responder = responder

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self._responder(request)

    @property
    def count(self) -> int:
        return len(self.requests)


def build(settings: Settings, responder, **kw) -> tuple[EnrichmentClient, Recorder]:
    rec = Recorder(responder)
    client = EnrichmentClient(
        settings, http_client=httpx.Client(transport=httpx.MockTransport(rec)), **kw
    )
    return client, rec


# --- canned feed responders ---
def tf_hit(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={
        "query_status": "ok",
        "data": [{"malware_printable": "Anubis", "threat_type": "botnet_cc"}],
    })


def tf_miss(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"query_status": "no_result", "data": []})


def vt_malicious(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={
        "data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1}}}
    })


def vt_suspicious_only(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={
        "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 3}}}
    })


def boom(_request: httpx.Request) -> httpx.Response:
    raise AssertionError("network must not be touched on the offline/no-key path")


def net_down(_request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("simulated offline")


# ------------------------------------------------------- offline abstention ---
def test_offline_reputation_abstains_without_touching_network():
    # A key IS present, but enrich_online=False must short-circuit before any HTTP.
    client, rec = build(mk_settings(enrich_online=False, abusech_auth_key="k"), boom)
    rep = client.reputation("some-c2.example")
    assert rep.verdict == NEUTRAL
    assert rep.abstained is True
    assert rec.count == 0                       # proved: no network while offline
    assert "abstain" in " ".join(rep.reasons).lower()


def test_no_key_reputation_abstains_neutral():
    client, rec = build(mk_settings(), tf_hit)   # online, but zero feeds configured
    rep = client.reputation("whatever.example")
    assert rep.verdict == NEUTRAL
    assert rep.abstained is True
    assert rep.sources == ()
    assert rec.count == 0


# --------------------------------------------------------- threat-feed hits ---
def test_threatfox_listed_and_cached():
    client, rec = build(mk_settings(abusech_auth_key="k"), tf_hit)
    rep = client.reputation("http://bad.host:8080/path")   # scheme/port/path stripped
    assert rep.verdict == LISTED
    assert rep.is_listed and not rep.abstained
    assert rep.score == 1.0
    assert "abuse.ch/ThreatFox" in rep.sources
    assert any("Anubis" in r for r in rep.reasons)
    # canonicalised to the same host -> served from cache, no second request
    again = client.reputation("bad.host")
    assert again.verdict == LISTED
    assert rec.count == 1


def test_absence_of_listing_is_neutral_not_clean():
    client, rec = build(mk_settings(abusech_auth_key="k"), tf_miss)
    rep = client.reputation("unlisted.example")
    assert rep.verdict == NEUTRAL
    assert rep.abstained is False               # we DID query — just found nothing
    assert rec.count == 1
    blob = " ".join(rep.reasons).lower()
    assert "absence" in blob                    # honesty: absence != benign
    assert rep.verdict not in {"clean", "benign", "guilty", "malicious"}


def test_virustotal_malicious_is_listed():
    client, rec = build(mk_settings(vt_api_key="v"), vt_malicious)
    rep = client.reputation("evil-domain.example")
    assert rep.verdict == LISTED
    assert "VirusTotal" in rep.sources
    assert rec.count == 1
    assert "domains" in str(rec.requests[0].url)


def test_virustotal_suspicious_is_supporting_only():
    client, _ = build(mk_settings(vt_api_key="v"), vt_suspicious_only)
    rep = client.reputation("grey.example")
    assert rep.verdict == SUSPICIOUS
    assert 0.0 < rep.score < 1.0                 # weaker than a hard listing


def test_ip_indicator_uses_the_ip_endpoint():
    client, rec = build(mk_settings(vt_api_key="v"), vt_malicious)
    rep = client.reputation("203.0.113.9")       # RFC 5737 TEST-NET-3
    assert rep.kind == "ipv4"
    assert rep.verdict == LISTED
    assert "ip_addresses" in str(rec.requests[0].url)


def test_source_error_abstains_never_crashes():
    # The only configured feed is unreachable -> abstain (NEUTRAL), don't raise.
    client, rec = build(mk_settings(abusech_auth_key="k"), net_down)
    rep = client.reputation("timeout.example")
    assert rep.verdict == NEUTRAL
    assert rep.abstained is True                 # nothing successfully queried
    assert rec.count == 1


# --------------------------------------------------------------- bad_asn ------
def test_bad_asn_abstains_without_a_resolver():
    client, _ = build(mk_settings(maxmind_license_key="present-but-unwired"), tf_hit)
    assert client.bad_asn("203.0.113.9") is None   # license key alone can't resolve -> abstain


def test_bad_asn_hit_matches_scorer_contract():
    # The scorer does: f"bad ASN {bad}" and getattr(bad, "asn", None). Prove both work.
    client = EnrichmentClient(mk_settings(), asn_resolver=lambda ip: 64512)
    hit = client.bad_asn("203.0.113.9")
    assert isinstance(hit, BadAsn)
    assert hit.asn == 64512
    assert str(hit).startswith("AS64512")
    assert f"bad ASN {hit}".startswith("bad ASN AS64512")
    # cached
    assert client.bad_asn("203.0.113.9") is hit


def test_bad_asn_resolved_but_not_seeded_is_neutral():
    client = EnrichmentClient(mk_settings(), asn_resolver=lambda ip: 15169)  # not on the seed
    assert client.bad_asn("203.0.113.9") is None   # neutral, NOT "good"


def test_bad_asn_custom_seed_and_bad_input():
    seed = {13335: {"org": "Overridden", "category": "test"}}
    client = EnrichmentClient(mk_settings(), asn_resolver=lambda ip: 13335, bad_asns=seed)
    hit = client.bad_asn("203.0.113.9")
    assert hit is not None and hit.org == "Overridden"
    assert client.bad_asn("not-an-ip") is None
    assert client.bad_asn("") is None
    assert client.bad_asn(None) is None


def test_bad_asn_resolver_failure_abstains():
    def kaboom(_ip: str) -> int:
        raise RuntimeError("resolver blew up")

    client = EnrichmentClient(mk_settings(), asn_resolver=kaboom)
    assert client.bad_asn("203.0.113.9") is None   # swallowed -> abstain


def test_bad_asn_feeds_the_real_scorer_destination_line():
    """End-to-end: the deterministic scorer consumes our .bad_asn and surfaces the ASN."""
    report = BehaviorReport(
        sample_id="t",
        run=RunMeta(coverage=0.9, activities_exercised=3, sensitive_apis_reached=2),
        events=[
            BehaviorEvent(
                seq=1, ts=1.0, source=EventSource.network, category=EventCategory.network,
                api="connect", summary="tcp connect to raw IP",
                net=NetInfo(dst_ip="203.0.113.9", dst_port=443),
            )
        ],
    )
    client = EnrichmentClient(
        mk_settings(), asn_resolver=lambda ip: 64512 if ip == "203.0.113.9" else None
    )
    result = c2_scorer.score(None, report, enrich=client)
    cand = next(c for c in result.candidates if c.endpoint.ip == "203.0.113.9")
    assert EvidenceLine.DESTINATION in cand.lines_fired
    assert cand.endpoint.asn == 64512
    assert any("bad ASN AS64512" in s.evidence for s in cand.signals)


def test_scorer_still_works_when_enrich_abstains():
    # A None-returning bad_asn (real offline behaviour) must not break scoring.
    report = BehaviorReport(
        sample_id="t",
        run=RunMeta(coverage=0.9),
        events=[
            BehaviorEvent(
                seq=1, ts=1.0, source=EventSource.network, category=EventCategory.network,
                api="connect", summary="tcp connect",
                net=NetInfo(dst_ip="185.220.101.50", dst_port=443),
            )
        ],
    )
    client = EnrichmentClient(mk_settings())      # no resolver -> bad_asn abstains
    result = c2_scorer.score(None, report, enrich=client)
    cand = next(c for c in result.candidates if c.endpoint.ip == "185.220.101.50")
    # direct-IP-no-DNS still fires; no phantom ASN was invented.
    assert EvidenceLine.DESTINATION in cand.lines_fired
    assert cand.endpoint.asn is None


# ----------------------------------------------------------------- DGA --------
def test_dga_suppresses_cdn_random_labels():
    d = EnrichmentClient(mk_settings()).dga_score("d3q0odxrp2wz1a.cloudfront.net")
    assert d.suppressed is True
    assert d.score == 0.0
    assert d.likely_algorithmic is False


def test_dga_flags_random_above_brand_and_stays_supporting():
    client = EnrichmentClient(mk_settings())
    rnd = client.dga_score("kq3z9xvm2p8w.xyz")
    brand = client.dga_score("google.com")
    assert rnd.score > brand.score
    assert rnd.likely_algorithmic is True
    assert brand.likely_algorithmic is False
    # DGA is never a standalone confirmation, and offline it cannot be confirmed at all.
    for d in (rnd, brand):
        assert d.supporting_only is True
        assert d.passive_dns_confirmed is False


def test_dga_is_computed_on_etld1_not_the_subdomain():
    client = EnrichmentClient(mk_settings())
    bare = client.dga_score("kq3z9xvm2p8w.xyz")
    subd = client.dga_score("www.login.kq3z9xvm2p8w.xyz")
    assert bare.label == "kq3z9xvm2p8w"
    assert subd.registrable == "kq3z9xvm2p8w.xyz"
    assert bare.score == subd.score              # subdomain noise ignored


def test_dga_on_an_ip_is_not_a_domain():
    d = EnrichmentClient(mk_settings()).dga_score("203.0.113.5")
    assert d.score == 0.0
    assert d.likely_algorithmic is False
    assert "IP" in d.reason


# ------------------------------------------------------- demo-seed honesty ----
def test_demo_seed_is_optin_and_clearly_labelled():
    host = "mock-c2.demo.internal"
    off = EnrichmentClient(mk_settings())                       # default: seed OFF
    assert off.reputation(host).verdict == NEUTRAL              # not presented as detection
    on = EnrichmentClient(mk_settings(), include_demo_seed=True)
    rep = on.reputation(host)
    assert rep.verdict == LISTED
    assert any("demo-seed" in s for s in rep.sources)
    joined = " ".join(rep.sources + rep.reasons).lower()
    assert "not general" in joined or "excluded from general" in joined


# ----------------------------------------------------------- infra / honesty --
def test_get_enrichment_client_is_cached_singleton():
    assert get_enrichment_client() is get_enrichment_client()
    assert isinstance(get_enrichment_client(), EnrichmentClient)


def test_context_manager_closes_owned_client():
    with EnrichmentClient(mk_settings()) as c:
        assert isinstance(c, EnrichmentClient)
    # no assertion on internals — just proves __enter__/__exit__/close don't raise


def test_module_uses_no_ai_and_no_repealed_section():
    src = MODULE_SRC.read_text(encoding="utf-8")
    # The decider path (which this feeds) must be pure code — no AI clients here either.
    for forbidden in ("import openai", "from openai", "chat.completions", "bifrost", "app.ai"):
        assert forbidden.lower() not in src.lower(), f"enrichment must not use AI — found {forbidden!r}"
    # Repealed IEA section must never appear on any artefact/module (BSA 2023 §63 is operative).
    assert "65B" not in src


def test_reputation_verdicts_are_never_a_clean_or_guilty_bill():
    assert {LISTED, SUSPICIOUS, NEUTRAL}.isdisjoint({"clean", "benign", "guilty", "malicious"})
    reps: list[Reputation] = [
        build(mk_settings(abusech_auth_key="k"), tf_hit)[0].reputation("a.example"),
        build(mk_settings(abusech_auth_key="k"), tf_miss)[0].reputation("b.example"),
        EnrichmentClient(mk_settings(enrich_online=False)).reputation("c.example"),
    ]
    for rep in reps:
        assert rep.verdict in {LISTED, SUSPICIOUS, NEUTRAL}

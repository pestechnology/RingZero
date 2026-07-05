"""IOC extractor unit tests — provenance, public-suffix validation, and base64 recurse.

These are deterministic (no network, no AI). The load-bearing case is the base64-wrapped
Telegram token: a secret hidden under one or two encoding layers must still be surfaced with
a ``decoded_from`` trail an examiner can follow.
"""
from __future__ import annotations

import base64
from pathlib import Path

from app.pipeline.ioc_extractor import extract_from, extract_iocs
from app.schemas import IOC

# A well-formed Telegram bot token (bot_id:secret, secret is 35 chars of [A-Za-z0-9_-]).
TG_SECRET = ("AZaz09_-" * 5)[:35]
TG_TOKEN = f"123456789:{TG_SECRET}"


def _by_type(iocs: list[IOC]) -> dict[str, list[IOC]]:
    out: dict[str, list[IOC]] = {}
    for i in iocs:
        out.setdefault(i.type, []).append(i)
    return out


def _values(iocs: list[IOC], typ: str) -> set[str]:
    return {i.value for i in iocs if i.type == typ}


# --------------------------------------------------------------------- domains
def test_domains_public_suffix_validated_and_android_noise_dropped():
    iocs = extract_from(
        "reach evilc2.io and http://schemas.android.com/apk/res/android "
        "and file.png and MainActivity.java and nope.invalidtldxyz",
        "res:strings.xml",
    )
    domains = _values(iocs, "domain")
    assert "evilc2.io" in domains
    # public-suffix validation drops file-extension / bogus-TLD false positives
    assert "file.png" not in domains
    assert "mainactivity.java" not in domains
    assert "nope.invalidtldxyz" not in domains
    # Android XML-namespace noise is dropped everywhere (domain AND url surfaces)
    assert "schemas.android.com" not in domains
    assert not any("android.com" in i.value for i in iocs)


def test_provenance_is_preserved_verbatim():
    iocs = extract_from("go https://plain.example.org/x", "dex:Lcom/evil/Main;->run()V")
    url = [i for i in iocs if i.type == "url"][0]
    assert url.provenance == "dex:Lcom/evil/Main;->run()V"
    assert url.decoded_from is None


# ------------------------------------------------------------------------- IPs
def test_ipv4_scope_marked_public_vs_rfc1918():
    iocs = extract_from(
        "c2 45.66.77.88 emu 10.0.2.2 lan 192.168.1.5 loop 127.0.0.1 ver 1.2.3.4.5",
        "asset:cfg",
    )
    by_val = {i.value: i for i in iocs if i.type == "ipv4"}
    assert set(by_val) == {"45.66.77.88", "10.0.2.2", "192.168.1.5", "127.0.0.1"}
    assert "scope=public" in by_val["45.66.77.88"].provenance
    assert "scope=private" in by_val["10.0.2.2"].provenance
    assert "scope=private" in by_val["192.168.1.5"].provenance
    assert "scope=loopback" in by_val["127.0.0.1"].provenance
    # a 5-octet version string ("1.2.3.4.5") must NOT be mistaken for an IPv4 address
    assert "1.2.3.4" not in by_val


def test_ipv6_public_private_and_no_cpp_scope_false_positive():
    iocs = extract_from(
        "v6 2001:4860:4860::8888 ll fe80::1 lo ::1 cpp std::vector foo::bar", "asset:cfg"
    )
    v6 = {i.value: i for i in iocs if i.type == "ipv6"}
    assert set(v6) == {"2001:4860:4860::8888", "fe80::1", "::1"}
    assert "scope=public" in v6["2001:4860:4860::8888"].provenance
    assert "scope=link_local" in v6["fe80::1"].provenance
    assert "scope=loopback" in v6["::1"].provenance
    # the C++ scope operator must never masquerade as an address
    assert not any(i.value in ("d::", "::") for i in iocs if i.type == "ipv6")


# ---------------------------------------------------------- urls / channels
def test_url_discord_firebase_are_distinct_not_generic_urls():
    discord = "https://discord.com/api/webhooks/123456789012345678/AbCdEf_gh-12345XYZ"
    firebase = "https://myproj.firebaseio.com/data.json"
    plain = "https://plain-site.example.org/p?x=1"
    iocs = extract_from(f"a {discord} b {firebase} c {plain}", "res")
    bt = _by_type(iocs)
    assert _values(iocs, "discord_webhook") == {discord}
    assert firebase in _values(iocs, "firebase")
    assert plain in _values(iocs, "url")
    # discord/firebase are NOT also double-counted as generic urls
    assert discord not in _values(iocs, "url")
    assert firebase not in _values(iocs, "url")
    # the plain url's host is surfaced as a domain lead
    assert "plain-site.example.org" in _values(iocs, "domain")
    assert set(bt) >= {"discord_webhook", "firebase", "url", "domain"}


def test_email_validated_and_e164_phone():
    iocs = extract_from(
        "ok agent.smith@mail-drop.example.net bad bob@host.invalidtldxyz ph +919812345678",
        "res",
    )
    assert _values(iocs, "email") == {"agent.smith@mail-drop.example.net"}
    assert _values(iocs, "phone") == {"+919812345678"}
    # an email whose domain has no valid public suffix is not emitted
    assert not any("invalidtldxyz" in i.value for i in iocs)


# ------------------------------------------------------------------- wallets
def test_crypto_wallets_btc_base58_bech32_and_eth():
    iocs = extract_from(
        "btc 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 "
        "seg bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq "
        "eth 0x52908400098527886E0F7030069857D2E4169EE7",
        "asset",
    )
    assert "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2" in _values(iocs, "wallet_btc")
    assert "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" in _values(iocs, "wallet_btc")
    assert "0x52908400098527886E0F7030069857D2E4169EE7" in _values(iocs, "wallet_eth")


# --------------------------------------------------------- tokens / secrets
def test_telegram_token_raw():
    iocs = extract_from(f"cfg token = {TG_TOKEN} ;", "dex:Lc/Bot;->key")
    tg = [i for i in iocs if i.type == "telegram_token"]
    assert len(tg) == 1
    assert tg[0].value == TG_TOKEN
    assert tg[0].decoded_from is None


def test_jwt_detected():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.SflKxwRJSMeKKF2QT4fwpMeJ"
    iocs = extract_from(f"auth: Bearer {jwt}", "asset")
    assert jwt in _values(iocs, "jwt")


def test_known_prefix_and_generic_high_entropy_api_keys():
    google = "AIza" + ("B1c2D3e4F5g6H7i8J9k0L1m2N3o4P5q6R7s")[:35]
    iocs = extract_from(f"k1={google}", "dex")
    gk = [i for i in iocs if i.type == "apikey"]
    assert google in {i.value for i in gk}
    assert any("key=google" in i.provenance for i in gk)

    # a bare high-entropy token with no known prefix is still surfaced (apikey or base64 blob)
    secret = "aB3xK9mZ7qL2pR5tW8vN4jH6cD1s"
    iocs2 = extract_from(f"secret {secret} tail", "dex")
    assert any(secret in i.value for i in iocs2 if i.type in ("apikey", "base64"))


# --------------------------------------------- base64 decode-and-recurse (core)
def test_base64_wrapped_telegram_token_is_peeled_with_provenance():
    blob = base64.b64encode(TG_TOKEN.encode()).decode()
    iocs = extract_from(f"blob {blob} end", "asset:config.dat")
    tg = [i for i in iocs if i.type == "telegram_token"]
    assert len(tg) == 1, "the token hidden under base64 must be recovered"
    assert tg[0].value == TG_TOKEN
    assert tg[0].decoded_from == blob            # tagged with the layer it was peeled from
    assert tg[0].provenance == "asset:config.dat"
    # the wrapper blob itself is also recorded as an IOC
    assert blob in _values(iocs, "base64")


def test_double_wrapped_base64_peels_every_layer():
    blob1 = base64.b64encode(TG_TOKEN.encode()).decode()
    blob2 = base64.b64encode(blob1.encode()).decode()
    iocs = extract_from(f" {blob2} ", "asset")
    tg = [i for i in iocs if i.type == "telegram_token"]
    assert len(tg) == 1
    assert tg[0].value == TG_TOKEN
    # innermost token was peeled from the inner layer; the chain is reconstructable
    assert tg[0].decoded_from == blob1
    b64 = {i.value: i.decoded_from for i in iocs if i.type == "base64"}
    assert b64.get(blob1) == blob2               # inner wrapper came from the outer wrapper
    assert b64.get(blob2) is None                # outer wrapper is top-level


# -------------------------------------------------------------- housekeeping
def test_empty_and_no_ioc_inputs_return_empty():
    assert extract_iocs([]) == []
    assert extract_iocs([("", "p"), ("just some ordinary words here", "p")]) == []


def test_returns_ioc_model_instances():
    iocs = extract_from("host evilc2.io ip 45.66.77.88", "res")
    assert iocs and all(isinstance(i, IOC) for i in iocs)


def test_extraction_is_deterministic():
    text = (
        f"host evilc2.io ip 45.66.77.88 tok {TG_TOKEN} "
        f"b64 {base64.b64encode(TG_TOKEN.encode()).decode()}"
    )
    first = [i.model_dump() for i in extract_from(text, "res")]
    second = [i.model_dump() for i in extract_from(text, "res")]
    assert first == second


# --------------------- real-APK false-positive regressions (from static-smoke calibration) ---
# Exact strings a benign F-Droid notes app produced before the precision fixes. These are the
# credibility guards: a benign app must not show wallets/api-keys/package-domains in its IOC set.
def test_reverse_dns_package_paths_are_not_domains():
    # Java/Android package + class paths must not surface as hosts, even when the final label is a
    # real gTLD (.space/.app/.run are all valid TLDs the PSL knows).
    text = ("android.widget.space androidx.profileinstaller.action.save org.fossify.notes.app "
            "java.lang.thread.run org.fossify.android.global")
    domains = _values(extract_from(text, "dex"), "domain")
    for fp in ("android.widget.space", "androidx.profileinstaller.action.save",
               "org.fossify.notes.app", "java.lang.thread.run", "org.fossify.android.global"):
        assert fp not in domains


def test_code_word_gtld_collisions_are_not_domains():
    # library / vCard field identifiers whose last segment is a colliding gTLD
    text = "periodformat.day periodformat.space adr.country logo.data sound.data v.photos"
    domains = _values(extract_from(text, "dex"), "domain")
    assert not (domains & {"periodformat.day", "periodformat.space", "adr.country",
                           "logo.data", "sound.data", "v.photos"})


def test_real_hosts_survive_the_code_identifier_filter():
    # the filter must NOT cost real hosts, incl. C2-favoured cheap gTLDs kept on the allowed side
    text = "api.telegram.org github.com www.apache.org cdn-update.xyz evil.top payload.io bad.app"
    domains = _values(extract_from(text, "dex"), "domain")
    for keep in ("api.telegram.org", "github.com", "cdn-update.xyz", "evil.top", "payload.io",
                 "bad.app"):
        assert keep in domains, f"{keep} must still be surfaced"


def test_version_number_after_version_field_is_not_a_public_ip():
    # FreeMarker's version.properties yielded "2.3.26.97" as a scope=public IPv4 before the fix
    iocs = extract_from("mavenVersion=2.3.26.97\nbuildNumber=2.2.98.13", "asset:freemarker/version.properties")
    assert not _values(iocs, "ipv4"), "dotted numbers after a version/build field are not IPv4 hosts"
    # keyed on the FIELD NAME, not the file name: a genuine IP in a version-named file still surfaces
    iocs2 = extract_from("c2host=45.66.77.88", "asset:config/version.properties")
    assert "45.66.77.88" in _values(iocs2, "ipv4")
    # and "server=" must NOT be mistaken for the "ver" keyword
    assert "203.0.113.9" in _values(extract_from("server=203.0.113.9", "dex"), "ipv4")


def test_dotted_quads_and_urls_in_comment_lines_are_documentation():
    # the real FreeMarker license file: version-format examples + a license URL, all in # comments,
    # then one live config line. Only the live value is a lead.
    text = (
        "# version-format examples (since FreeMarker 2.3.22):\n"
        "#   2.3.27.nightly -> 2.3.26.97\n"
        "#   2.3.0.rc1      -> 2.2.99.1\n"
        "# see http://www.apache.org/licenses/LICENSE-2.0\n"
        "c2host=45.66.77.88\n"
    )
    iocs = extract_from(text, "asset:freemarker/version.properties")
    assert _values(iocs, "ipv4") == {"45.66.77.88"}      # examples in comments are not IOCs
    assert "www.apache.org" not in _values(iocs, "domain")  # license boilerplate in a comment
    assert not _values(iocs, "url")


def test_generic_apikey_needs_secret_context_not_svg_path_data():
    # the exact SVG vector-drawable path string that surfaced as a bogus "apikey" on the benign app
    # (space-delimited, as it appeared among decoded resource strings — GENERIC_SECRET_RE matches it)
    svg = "30H16V14h24v16zm-22-2h20V16H18v12z"
    assert not _values(extract_from(f"icon {svg} end", "asset:res/9y.xml"), "apikey")
    # with a secret-like field name in front, the same generic-shape token IS surfaced as a lead
    key = "aB3xK9mZ7qL2pR5tW8vN4jH6cD1s"
    assert any(key in v for v in _values(extract_from(f'apiKey="{key}"', "dex"), "apikey"))


# -------------------------------------------------------- honesty invariants
def test_module_is_ai_free_and_carries_no_repealed_statute_string():
    src = Path(
        __file__
    ).resolve().parent.parent.joinpath("app", "pipeline", "ioc_extractor.py").read_text()
    # deterministic core: no AI in the decision path
    for forbidden in ("import openai", "from openai", "chat.completions", "app.ai", "anthropic"):
        assert forbidden not in src, f"IOC extraction must be AI-free — found {forbidden!r}"
    # the repealed statute reference must never appear on a generated artefact or in code
    assert "65B" not in src and "65b" not in src


def test_no_verdict_language_in_emitted_iocs():
    # IOCs are leads, never verdicts: extraction must not stamp a sample clean/guilty.
    iocs = extract_from(f"host evilc2.io ip 45.66.77.88 tok {TG_TOKEN}", "res")
    blob = " ".join(f"{i.type} {i.value} {i.provenance}" for i in iocs).lower()
    for word in ("verdict", "guilty", "clean", "malicious"):
        assert word not in blob

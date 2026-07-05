"""Unit tests for the static engine's PURE helpers (no APK, no androguard, no network).

androguard end-to-end needs a real APK (integration phase), so we exercise the deterministic helpers
that carry the logic — permission-severity join, dangerous-combo detection, ABI gate, packer heuristic,
dynamic-load detection, cert building, extraction-yield — plus the honesty + import-safety invariants.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from app.pipeline import static_engine as se
from app.schemas import IOC, Component, Severity

BACKEND = Path(__file__).resolve().parent.parent
DATA_FILE = BACKEND / "app" / "data" / "permission_severity.json"


# ------------------------------------------------------------------ data table
def test_permission_table_loads_and_maps_onto_severity_enum():
    raw = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    assert "permissions" in raw and raw["permissions"], "expected a non-empty 'permissions' block"
    for name, entry in raw["permissions"].items():
        assert entry["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}, name
        assert entry.get("category"), f"{name} missing category"
        # every declared severity string must round-trip to the frozen Severity enum
        assert se._coerce_severity(entry["severity"]) in Severity
    # spot-check anchors across the severity range
    assert se.PERMISSION_TABLE["SEND_SMS"] == {"severity": "CRITICAL", "category": "sms"}
    assert se.PERMISSION_TABLE["BIND_ACCESSIBILITY_SERVICE"]["severity"] == "CRITICAL"
    assert se.PERMISSION_TABLE["INTERNET"] == {"severity": "LOW", "category": "network"}


# ------------------------------------------------------------------ permission join
def test_join_permissions_joins_severity_and_sorts_most_severe_first():
    perms = se.join_permissions([
        "android.permission.INTERNET",
        "android.permission.SEND_SMS",
        "com.vendor.CUSTOM_PERMISSION",   # unknown/third-party -> LOW/other
    ])
    by_name = {p.name: p for p in perms}
    assert by_name["android.permission.SEND_SMS"].severity is Severity.CRITICAL
    assert by_name["android.permission.SEND_SMS"].category == "sms"
    assert by_name["android.permission.INTERNET"].severity is Severity.LOW
    assert by_name["com.vendor.CUSTOM_PERMISSION"].severity is Severity.LOW
    assert by_name["com.vendor.CUSTOM_PERMISSION"].category == "other"
    # most-severe-first ordering: CRITICAL SEND_SMS leads
    assert perms[0].name == "android.permission.SEND_SMS"


def test_join_permissions_accepts_injected_table_and_med_alias():
    table = {"FOO": {"severity": "MED", "category": "test"}}
    perms = se.join_permissions(["x.y.FOO"], table=table)
    assert perms[0].severity is Severity.MEDIUM
    assert perms[0].category == "test"


# ------------------------------------------------------------------ dangerous combos
def test_sms_combo_requires_both_read_and_send():
    assert se.detect_dangerous_combos({"READ_SMS"}) == []
    assert se.detect_dangerous_combos({"SEND_SMS"}) == []
    combos = se.detect_dangerous_combos({"READ_SMS", "SEND_SMS"})
    assert any("SMS read+send" in c for c in combos)


def test_all_four_dangerous_capabilities_detected_from_full_names():
    combos = se.detect_dangerous_combos([
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.BIND_DEVICE_ADMIN",
    ])
    joined = " | ".join(combos)
    assert "SMS read+send" in joined
    assert "BIND_ACCESSIBILITY_SERVICE" in joined
    assert "SYSTEM_ALERT_WINDOW" in joined
    assert "BIND_DEVICE_ADMIN" in joined


# ------------------------------------------------------------------ native ABIs + gate
def test_native_abis_extracted_from_lib_paths():
    files = ["lib/arm64-v8a/a.so", "lib/armeabi-v7a/b.so", "lib/x86/c.so",
             "lib/bogus-abi/d.so", "assets/e", "classes.dex"]
    assert se.native_abis_from_files(files) == ["arm64-v8a", "armeabi-v7a", "x86"]


def test_abi_gate_true_false_none():
    assert se.abi_supported_for([]) is None                                  # no native libs
    assert se.abi_supported_for(["arm64-v8a", "armeabi-v7a"]) is True        # sandbox ABI present
    assert se.abi_supported_for(["armeabi-v7a", "x86"]) is False             # 32-bit/x86 only on arm64
    assert se.abi_supported_for(["x86"], sandbox_abi="x86") is True          # gate honours sandbox arg


# ------------------------------------------------------------------ dynamic-load signals
def test_dynamic_load_signals_detected_and_deduplicated():
    strings = [
        "Ldalvik/system/DexClassLoader;",
        "Ldalvik/system/DexClassLoader;",            # duplicate must collapse
        "java.lang.reflect.Method",
        "com.example.Harmless",
    ]
    sigs = se.detect_dynamic_load_signals(strings)
    assert any("DexClassLoader" in s for s in sigs)
    assert any("Method.invoke" in s for s in sigs)
    assert len(sigs) == len(set(sigs))


def test_dynamic_load_signals_empty_when_absent():
    assert se.detect_dynamic_load_signals(["hello", "com.example.App"]) == []


# ------------------------------------------------------------------ packer heuristic
def test_packer_signature_recognised():
    score, names = se.assess_packer(["lib/arm64-v8a/libjiagu.so", "classes.dex"], [])
    assert score >= 60
    assert "Qihoo 360 Jiagu" in names


def test_packer_benign_scores_zero():
    score, names = se.assess_packer(
        ["classes.dex", "res/layout/main.xml", "lib/arm64-v8a/libnative-lib.so"], [])
    assert score == 0
    assert names == []


def test_packer_staged_asset_and_dynload_accumulate_and_cap():
    # staged dex in assets (+25) alone
    s1, _ = se.assess_packer(["assets/payload.dex"], [])
    assert s1 == 25
    # dynamic-load capability bumps but is capped at +30
    s2, _ = se.assess_packer(["classes.dex"], ["a", "b", "c"])
    assert s2 == 30
    # everything at once cannot exceed 100
    s3, names = se.assess_packer(
        ["lib/arm64-v8a/libjiagu.so", "assets/payload.dex"], ["a", "b"])
    assert s3 == 100
    assert "Qihoo 360 Jiagu" in names


def test_needs_dynamic_paths():
    assert se.needs_dynamic(60, [], 5, has_code=True) is True          # packed
    assert se.needs_dynamic(0, ["reflection"], 5, has_code=True) is True  # loads at runtime
    assert se.needs_dynamic(0, [], 0, has_code=True) is True           # statically blind
    assert se.needs_dynamic(0, [], 5, has_code=True) is False          # plaintext IOCs recovered
    assert se.needs_dynamic(0, [], 0, has_code=False) is False         # no dex at all


# ------------------------------------------------------------------ native packer + encrypted stage-2
def test_assess_packer_names_native_np_packer():
    # the fake e-Challan dropper's native packer libs must now be recognised (regression for the miss).
    score, names = se.assess_packer(
        ["lib/arm64-v8a/libnpdcc.so", "lib/x86/libnp_protect_res.so", "classes.dex"], [])
    assert score >= 60
    assert any("NP-family" in n for n in names)


def test_shannon_entropy_bounds():
    import os
    assert se._shannon_entropy(b"\x00" * 4096) < 0.1           # structured/all-zero ⇒ ~0
    assert se._shannon_entropy(os.urandom(8192)) > 7.5         # random/encrypted ⇒ near 8


def test_detect_encrypted_payloads_flags_hidden_blob_skips_media():
    import os
    hidden = "assets/ۦۖ۫/x"                     # obfuscated (Arabic-script) path
    files = {hidden: os.urandom(50 * 1024),                    # high-entropy, no known magic -> flagged
             "res/raw/pic.png": b"\x89PNG\r\n\x1a\n" + os.urandom(50 * 1024),  # media magic -> skipped
             "assets/tiny": os.urandom(1024)}                  # below size floor -> skipped

    class _APK:
        def get_file(self, n):
            return files[n]

    hits = se.detect_encrypted_payloads(_APK(), [*files, "classes.dex"])
    assert len(hits) == 1
    assert hidden in hits[0] and "obfuscated path" in hits[0] and "entropy=" in hits[0]


# ------------------------------------------------------------------ extraction yield
def test_extraction_yield_counts_usable_iocs_only():
    iocs = [
        IOC(type="domain", value="c2.example.net", provenance="dex"),
        IOC(type="ipv4", value="185.10.10.10", provenance="dex"),
        IOC(type="base64", value="aGVsbG8=", provenance="dex"),   # raw container, not a lead
    ]
    assert se.compute_extraction_yield(iocs) == 2
    assert se.compute_extraction_yield([]) == 0


# ------------------------------------------------------------------ signing cert
def test_build_signing_cert_flags_debug_and_self_signed():
    subject = "Common Name: Android Debug, Organization: Android, Country: US"
    cert = se.build_signing_cert(subject=subject, issuer=subject, serial="1",
                                 pubkey_der=b"public-key-bytes", scheme="v2")
    assert cert.is_debug is True
    assert cert.is_self_signed is True
    assert cert.scheme == "v2"
    assert len(cert.sha256) == 64  # sha256 hexdigest of the pubkey DER


def test_build_signing_cert_rfc4514_non_debug_non_self_signed():
    cert = se.build_signing_cert(
        subject="CN=ACME Payments,O=ACME,C=IN",
        issuer="CN=ACME Root CA,O=ACME,C=IN",
        pubkey_der=b"", scheme="v3")
    assert cert.is_debug is False
    assert cert.is_self_signed is False
    assert cert.sha256 == ""  # no pubkey bytes -> empty fingerprint, not a crash


# ------------------------------------------------------------------ components + file tree
def test_component_risk_notes_flag_boot_and_sms_receivers():
    comps = [
        Component(kind="receiver", name=".BootRcv", exported=True,
                  intent_filters=["android.intent.action.BOOT_COMPLETED"]),
        Component(kind="receiver", name=".SmsRcv", exported=False,
                  intent_filters=["android.provider.Telephony.SMS_RECEIVED"]),
        Component(kind="activity", name=".MainActivity", exported=True,
                  intent_filters=["android.intent.action.MAIN"]),
    ]
    notes = se.component_risk_notes(comps)
    text = " || ".join(notes)
    assert "auto-start on boot" in text and "exported" in text
    assert "SMS intercept" in text and "internal" in text
    assert "MainActivity" not in text  # benign MAIN action must not be flagged


def test_summarize_file_tree_counts():
    summary = se.summarize_file_tree(
        ["classes.dex", "classes2.dex", "assets/config.json", "lib/arm64-v8a/libfoo.so", "res/x"])
    assert "2 dex" in summary
    assert "1 assets" in summary
    assert "1 native .so" in summary
    assert "arm64-v8a" in summary


# ------------------------------------------------------------------ honesty + no-AI
def test_module_uses_no_ai():
    src = Path(se.__file__).read_text(encoding="utf-8").lower()
    for forbidden in ("import openai", "from openai", "chat.completions", "app.ai", "bifrost"):
        assert forbidden not in src, f"static engine must be pure code — found {forbidden!r}"


def test_no_repealed_65b_reference_in_module_or_data():
    src = Path(se.__file__).read_text(encoding="utf-8").lower()
    data = DATA_FILE.read_text(encoding="utf-8").lower()
    assert "65b" not in src and "65b" not in data


def test_emitted_helper_strings_avoid_verdict_language():
    # Strings the engine actually EMITS into StaticResult must never label a sample.
    emitted: list[str] = []
    emitted += se.detect_dangerous_combos(
        {"READ_SMS", "SEND_SMS", "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "BIND_DEVICE_ADMIN"})
    emitted += se.component_risk_notes([
        Component(kind="receiver", name=".B", exported=True,
                  intent_filters=["android.intent.action.BOOT_COMPLETED"])])
    emitted.append(se.summarize_file_tree(["classes.dex", "assets/x.json"]))
    for perm in se.join_permissions(["android.permission.SEND_SMS"]):
        emitted.append(perm.category)
    blob = " ".join(emitted).lower()
    for banned in ("guilty", "clean", "65b"):
        assert banned not in blob, f"emitted artefact text must not contain {banned!r}"


# ------------------------------------------------------------------ import safety
def test_import_never_requires_androguard():
    """Importing the module and using pure helpers must work even if androguard is unimportable."""
    script = (
        "import builtins\n"
        "real = builtins.__import__\n"
        "def blocked(name, *a, **k):\n"
        "    if name.split('.')[0] == 'androguard':\n"
        "        raise ImportError('androguard blocked for test')\n"
        "    return real(name, *a, **k)\n"
        "builtins.__import__ = blocked\n"
        "from app.pipeline import static_engine as se\n"
        "assert se.PERMISSION_TABLE, 'permission table should load without androguard'\n"
        "assert se.abi_supported_for(['arm64-v8a']) is True\n"
        "assert se.assess_packer(['lib/arm64-v8a/libjiagu.so'], [])[0] >= 60\n"
        "print('IMPORT_OK')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script], cwd=str(BACKEND),
        capture_output=True, text=True, timeout=60, check=False)
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}"
    assert "IMPORT_OK" in proc.stdout

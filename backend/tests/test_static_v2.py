"""sa2.0 static-engine tests — the new packer/obfuscation, deep-DEX, native, deobfuscation,
evasion and YARA capabilities. All pure (no APK / no androguard) — synthetic inputs only.

Mirrors the engine's honesty bar: assertions check that signals FIRE on malware-shaped input and
DO NOT fire on benign-shaped input, and that emitted labels never contain verdict language.
"""
from __future__ import annotations

import base64
import subprocess
import sys
from pathlib import Path

import pytest

from app.pipeline import binutils, deobfuscate, dex_deep, signatures, yara_engine

BACKEND = Path(__file__).resolve().parent.parent


# =============================================================== binutils =====
def test_entropy_low_for_uniform_high_for_random():
    assert binutils.shannon_entropy(b"\x00" * 4096) == 0.0
    assert binutils.shannon_entropy(b"AAAAAAAA") < 1.0
    # 256 distinct bytes = maximum entropy (8 bits/byte)
    assert binutils.shannon_entropy(bytes(range(256))) == pytest.approx(8.0, abs=1e-9)


def test_entropy_classification_bands():
    assert "low" in binutils.classify_entropy(4.0)
    assert binutils.classify_entropy(7.5).startswith("high")


def test_ascii_and_utf16_string_carving():
    data = b"\x00\x01http://evil.example\x00\x02" + "wß".encode() + b"\xff"
    ascii_hits = binutils.ascii_strings(data, min_len=4)
    assert any("http://evil.example" in s for s in ascii_hits)
    # utf-16le "hello"
    u16 = "hello".encode("utf-16-le")
    assert any("hello" in s for s in binutils.utf16le_strings(b"\x00" + u16 + b"\x00", min_len=4))


def test_carve_strings_caps_and_dedupes():
    data = b"AAAABBBB" * 10  # repeated -> dedup
    out = binutils.carve_strings(data, min_len=4, cap=5)
    assert len(out) <= 5
    assert len(out) == len(set(out))


# ============================================================= signatures =====
def test_packer_signatures_load_from_data_file():
    sigs = signatures.load_packer_signatures()
    assert sigs.get("libjiagu") == "Qihoo 360 Jiagu"
    assert "libdexprotector" in sigs  # a sa2.0 addition


def test_evasion_and_api_categories_present():
    ev = signatures.load_evasion_signatures()
    assert {"emulator", "root", "anti_instrumentation"} <= set(ev)
    api = signatures.load_api_signatures()
    assert "runtime_code_loading" in api


def test_match_markers_is_substring_and_deduped():
    # same label reachable twice must collapse to one
    cats = {"c": [("ro.kernel.qemu", "emulator probe")], "d": [("qemud", "emulator probe")]}
    hits = signatures.match_markers("blah ro.kernel.qemu qemud blah", cats)
    assert hits == ["emulator probe"]
    assert signatures.match_markers("nothing here", cats) == []


# ============================================================== dex_deep =====
def test_detect_evasion_fires_on_emulator_and_root_probes():
    strings = ["ro.kernel.qemu", "/system/bin/su", "com.topjohnwu.magisk", "harmless.string"]
    hits = dex_deep.detect_evasion(strings)
    assert any("QEMU" in h or "emulator" in h.lower() for h in hits)
    assert any("root" in h.lower() for h in hits)


def test_detect_evasion_quiet_on_benign_strings():
    assert dex_deep.detect_evasion(["hello", "com.example.App", "MainActivity", "addView"]) == []


def test_detect_suspicious_apis_from_descriptor_pool():
    strings = ["Ldalvik/system/DexClassLoader;", "getDeclaredMethod",
               "content://sms/inbox", "Ljava/lang/String;"]
    hits = dex_deep.detect_suspicious_apis(strings)
    assert any("DexClassLoader" in h for h in hits)
    assert any("SMS" in h for h in hits)


def test_name_obfuscation_ratio_high_when_renamed():
    classes = [f"Lcom/evil/{c};" for c in ("a", "b", "c", "ab", "d")] + ["Lcom/evil/RealName;"]
    ratio = dex_deep.name_obfuscation_ratio(classes)
    assert ratio >= 0.5
    # framework classes are excluded from the denominator
    assert dex_deep.name_obfuscation_ratio(["Landroidx/core/a;", "Lkotlin/b;"]) == 0.0


# =========================================================== deobfuscate =====
def test_hex_hidden_url_recovered():
    url = "http://c2.evil-example.net/gate.php"
    hidden = url.encode().hex()
    iocs = deobfuscate.recover_hidden_iocs(f"cfg = {hidden}", "dex")
    assert any(i.type == "url" and "c2.evil-example.net" in i.value for i in iocs)
    assert any(i.decoded_from == "hex" for i in iocs)


def test_single_byte_xor_hidden_telegram_token_recovered():
    token = "1234567890:AAFmVeryFakeBotTokenPaddingXyz12345"  # 10 digits : 35 chars
    key = 0x5A
    xored = bytes(b ^ key for b in token.encode())
    blob = base64.b64encode(xored).decode()
    iocs = deobfuscate.recover_hidden_iocs(f"config blob {blob} end", "dex")
    assert any(i.type == "telegram_token" for i in iocs), [i.value for i in iocs]
    assert any("xor:0x5a" in (i.decoded_from or "") for i in iocs)


def test_deobfuscation_no_false_positives_on_random_text():
    # ordinary long tokens must not brute-force into fake IOCs
    text = "sessionId=ZmFrZS1zZXNzaW9uLWlkLW5vdC1hLXNlY3JldA " + "deadbeef" * 8
    assert deobfuscate.recover_hidden_iocs(text, "dex") == []


# ================================================================ yara ========
def test_yara_engine_compiles_project_rules_and_matches_packer():
    if not yara_engine.available():
        pytest.skip("yara-python or rules unavailable in this environment")
    assert "Qihoo 360 Jiagu" in yara_engine.scan_bytes(b"stub \x00 libjiagu \x00 data")
    assert yara_engine.scan_bytes(b"just some benign bytes with no signature") == []


# =========================================================== obfuscation ======
def test_score_obfuscation_combines_signals_and_caps():
    from app.pipeline.static_engine import _score_obfuscation
    # base signature 60 + yara packer 40 -> capped 100, name merged
    score, names = _score_obfuscation(60, ["Qihoo 360 Jiagu"], ["DexProtector (Licel)"], 5.0, 0.0)
    assert score == 100 and "DexProtector (Licel)" in names
    # entropy + identifier-obfuscation each add a bounded amount on top of a zero base
    score2, _ = _score_obfuscation(0, [], [], 7.5, 0.5)
    assert score2 == 30  # 15 (entropy) + 15 (obf ratio)
    # evasion yara rules must NOT be counted as packers
    score3, names3 = _score_obfuscation(0, [], ["evasion_root_checks"], 0.0, 0.0)
    assert score3 == 0 and names3 == []


# =============================================================== honesty ======
def test_emitted_labels_avoid_verdict_language():
    blob_parts: list[str] = []
    for table in signatures.load_evasion_signatures().values():
        blob_parts += [label for _m, label in table]
    for table in signatures.load_api_signatures().values():
        blob_parts += [label for _m, label in table]
    blob_parts += list(signatures.load_packer_signatures().values())
    blob = " ".join(blob_parts).lower()
    for banned in ("guilty", "clean", "malicious", "verdict", "65b"):
        assert banned not in blob, f"emitted signature label contains {banned!r}"


def test_new_pure_modules_import_without_androguard():
    script = (
        "import builtins\n"
        "real = builtins.__import__\n"
        "def blocked(name, *a, **k):\n"
        "    if name.split('.')[0] == 'androguard':\n"
        "        raise ImportError('blocked')\n"
        "    return real(name, *a, **k)\n"
        "builtins.__import__ = blocked\n"
        "from app.pipeline import binutils, signatures, deobfuscate, dex_deep, yara_engine\n"
        "assert dex_deep.detect_evasion(['ro.kernel.qemu'])\n"
        "print('OK')\n"
    )
    proc = subprocess.run([sys.executable, "-c", script], cwd=str(BACKEND),
                          capture_output=True, text=True, timeout=60, check=False)
    assert proc.returncode == 0, proc.stderr
    assert "OK" in proc.stdout

"""Unit tests for the REFINED static pre-screen rule (`scripts/benchmark.py::static_suspicious`).

These are pure decision-table tests — no APK, no androguard, no subprocess. They pin the refined
two-signal flag (`dangerous_combos OR c2_service_ioc`) and the ASYMMETRIC CRASH/TIMEOUT accounting.

Framing (mirrors CLAUDE.md + the rule docstring): this is a flag-for-DYNAMIC-detonation TRIAGE rule
on WEAK labels, NOT a C2 verdict; a non-flag means INCONCLUSIVE ('possible evasion'), never 'clean'.
"""
from __future__ import annotations

import sys
from pathlib import Path

# Import the benchmark module. `scripts/__init__.py` makes it importable under pytest's
# pythonpath="."; the sys.path shim is a belt-and-suspenders fallback so this test collects even if
# it is run from an unusual cwd. Neither affects `python scripts/benchmark.py`.
_SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
if str(_SCRIPTS.parent) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS.parent))

from app.schemas import IOC, StaticResult  # noqa: E402
from scripts import benchmark  # noqa: E402


# ------------------------------------------------------------------ fixtures
def _ioc(ioc_type: str, value: str = "x") -> IOC:
    return IOC(type=ioc_type, value=value, provenance="dex:La/b/C;->m")


def _public_ip_ioc() -> IOC:
    return IOC(type="ipv4", value="203.0.113.7", provenance="dex:La/b/C;->m scope=public")


def _result(**kw) -> StaticResult:
    return StaticResult(**kw)


# ------------------------------------------------------------------ the primary discriminator flags
def test_dangerous_combos_flags():
    ok, reasons = benchmark.static_suspicious(_result(dangerous_combos=["sms_read+net_send"]))
    assert ok is True
    assert reasons == ["dangerous_combos:1"]


def test_dangerous_combos_count_is_reported():
    ok, reasons = benchmark.static_suspicious(
        _result(dangerous_combos=["sms_read+net_send", "contacts_read+net_send"])
    )
    assert ok is True
    assert reasons == ["dangerous_combos:2"]


# ------------------------------------------------------------------ the c2 escape hatch flags
def test_c2_service_ioc_escape_hatch_flags_each_named_channel():
    # Every named-C2-channel token type in C2_IOC_TYPES must independently trip the escape hatch —
    # an evasive sample that suppresses its dangerous API combos but leaks a channel token is still
    # flagged for detonation (CLAUDE.md 'evidence-degraded single-class HIGH').
    assert benchmark.C2_IOC_TYPES == {"telegram_token", "discord_webhook", "firebase"}
    for t in benchmark.C2_IOC_TYPES:
        ok, reasons = benchmark.static_suspicious(_result(iocs=[_ioc(t)]))
        assert ok is True, f"{t} should flag via the c2 escape hatch"
        assert reasons == ["c2_service_ioc"]


def test_both_signals_report_both_reasons():
    ok, reasons = benchmark.static_suspicious(
        _result(dangerous_combos=["sms_read+net_send"], iocs=[_ioc("telegram_token")])
    )
    assert ok is True
    assert reasons == ["dangerous_combos:1", "c2_service_ioc"]


# ------------------------------------------------------------------ DROPPED signals must NOT flag alone
def test_packer_alone_does_not_flag():
    # packer>=50 was INVERTED on the internal set (benign 22.0% > malware 8.3%) — dropped from the
    # flag. A high packer score with nothing else must NOT flag (still measured in the per-signal
    # table via _signals, just not OR-ed into the decision).
    ok, reasons = benchmark.static_suspicious(_result(packer_score=100))
    assert ok is False
    assert reasons == []


def test_native_libs_alone_does_not_flag():
    ok, reasons = benchmark.static_suspicious(_result(native_abis=["arm64-v8a"]))
    assert ok is False
    assert reasons == []


def test_must_run_dynamically_alone_does_not_flag():
    ok, reasons = benchmark.static_suspicious(_result(must_run_dynamically=True))
    assert ok is False
    assert reasons == []


def test_hardcoded_public_ip_alone_does_not_flag():
    # NOISY on the internal set (benign 28.0% — CDN/analytics) — dropped from the flag.
    ok, reasons = benchmark.static_suspicious(_result(iocs=[_public_ip_ioc()]))
    assert ok is False
    assert reasons == []


def test_non_c2_ioc_alone_does_not_flag():
    ok, reasons = benchmark.static_suspicious(_result(iocs=[_ioc("domain", "example.com")]))
    assert ok is False
    assert reasons == []


def test_dropped_signals_together_still_do_not_flag():
    # packer + public IP + native + must_run_dynamically, but NO dangerous_combos and NO c2 token:
    # the whole point of the refinement is that this combination is INCONCLUSIVE, not flagged.
    ok, reasons = benchmark.static_suspicious(
        _result(packer_score=90, native_abis=["arm64-v8a"], must_run_dynamically=True,
                iocs=[_public_ip_ioc()])
    )
    assert ok is False
    assert reasons == []


def test_empty_result_does_not_flag_but_is_never_clean():
    # A non-flag is INCONCLUSIVE ('possible evasion'), never 'clean' — the rule only ever returns a
    # flag-or-not; the 'not clean' semantics live in the caller's honesty framing.
    ok, reasons = benchmark.static_suspicious(_result())
    assert ok is False
    assert reasons == []


# ------------------------------------------------------------------ asymmetric CRASH / TIMEOUT accounting
def test_crash_is_bucketed_as_inconclusive_anti_analysis():
    # A subprocess CRASH (androguard parser death) => inconclusive anti-analysis flag: bucketed via
    # `crash`, tagged, but NOT folded into the composite `suspicious`.
    row = benchmark._fail_row(("malicious", "/x/deadbeef.apk"),
                              "CRASH:anti-analysis?:exit1", crash=True)
    assert row["crash"] is True
    assert row["suspicious"] is False          # separate bucket, never folded into recall/FP
    assert row["parsed"] is False
    assert "anti-analysis?" in row["reasons"][0]


def test_timeout_is_unparsed_and_not_flagged():
    # A size/hang TIMEOUT is indistinguishable offline from a big benign app => unparsed, NOT flagged,
    # NOT crash-bucketed (avoids sweeping ~59 benign into the FP).
    row = benchmark._fail_row(("benign", "/x/big_benign.apk"), "TIMEOUT")
    assert row["crash"] is False
    assert row["suspicious"] is False
    assert row["parsed"] is False


def test_crash_and_timeout_stay_distinct_buckets():
    crash = benchmark._fail_row(("malicious", "/x/a.apk"), "CRASH:anti-analysis?:exit-11", crash=True)
    timeout = benchmark._fail_row(("benign", "/x/b.apk"), "TIMEOUT")
    assert crash["crash"] is True and timeout["crash"] is False


# ------------------------------------------------------------------ JSONL offline-rescoring row shape
def test_jsonl_row_carries_signals_and_crash_for_offline_rescoring():
    signals = benchmark._signals(_result(dangerous_combos=["c"], packer_score=99))
    row = {"label": "malicious", "parsed": True, "suspicious": True, "reasons": ["dangerous_combos:1"],
           "crash": False, "signals": signals, "category": "a.b", "yield": 3}
    jr = benchmark._jsonl_row(("malicious", "/corpus/DEADBEEFCAFE.apk.zip"), row)
    assert jr["sha256"] == "DEADBEEFCAFE"      # digest from filename, .apk.zip stripped
    assert jr["crash"] is False
    assert jr["signals"]["packer>=50"] is True  # every raw signal persisted => rescore w/o re-parse
    assert jr["reason"] == "dangerous_combos:1"


def test_jsonl_row_strips_plain_apk_suffix():
    jr = benchmark._jsonl_row(("benign", "/corpus/ABC123.apk"),
                              {"label": "benign", "parsed": True, "suspicious": False})
    assert jr["sha256"] == "ABC123"

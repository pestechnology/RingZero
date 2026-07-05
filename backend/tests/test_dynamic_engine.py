"""Dynamic-engine tests — the normalizer is the one deterministic, unit-tested unit.

The live engine (analyzer/backends/network/stimulator + the Frida `hooks/*.js`) is CODE-ONLY and
never executed here (no emulator, no adb, no Frida, no sockets). We test only `normalizer.normalize`:
that it merges synthetic raw frida-events + logcat into a schema-valid `behavior.v1` `BehaviorReport`,
stamps the host clock, computes coverage, and gets the tool-FAILURE-vs-DORMANCY degradation logic
right — including the honesty invariant that a dormant/evasive run is NEVER silently "clean".

`engine/` lives at the repo root (outside `backend/`), so we put the repo root on `sys.path` here —
without touching any shared config — and import the namespace-packaged module.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from engine.dynamic import normalizer as dyn_norm  # noqa: E402
from engine.dynamic.normalizer import (  # noqa: E402
    COVERAGE_ADEQUATE,
    Degradation,
    RawCapture,
    degradation_class,
    normalize,
)

from app.schemas import SCHEMA_VERSION, BehaviorReport, EventCategory  # noqa: E402

# A fixed clock so every synthetic timestamp is deterministic (no time.time() dependence).
BASE = 1_751_508_000.0


# =========================================================== builders =======
def _frida(hook: str, dt: float, **kw) -> dict:
    """One raw frida `send()` payload, host-stamped at BASE+dt (as the on_message handler would)."""
    ev = {"hook": hook, "host_ts": BASE + dt}
    ev.update(kw)
    return ev


def _capture(events: list[dict], *, coverage=0.7, activities=4, sensitive=5,
             emulator=False, stimulations=("grant", "ui"), tool_status=None,
             logcat=(), degradations=()) -> dict:
    return {
        "sample_id": "sha256:test",
        "package": "com.test.app",
        "frida_events": events,
        "logcat_lines": list(logcat),
        "run_meta": {
            "started_at": "2025-07-03T02:00:00Z",
            "api_level": 30,
            "abi": "arm64-v8a",
            "coverage": coverage,
            "activities_exercised": activities,
            "sensitive_apis_reached": sensitive,
            "emulator_detection_fired": emulator,
            "app_resume_epoch": BASE,
            "stimulations": list(stimulations),
            "degradations": list(degradations),
        },
        "tool_status": tool_status if tool_status is not None else {
            "frida_attached": True, "pcap_captured": True, "logcat_captured": True, "teardown_ok": True,
        },
        "artifacts": {"pcap": "raw.pcap", "logcat": "logcat.txt"},
    }


def _valid(report: BehaviorReport) -> None:
    """Round-trip through pydantic to prove the report is schema-valid behavior.v1."""
    assert isinstance(report, BehaviorReport)
    assert report.schema_version == SCHEMA_VERSION == "behavior.v1"
    BehaviorReport.model_validate(report.model_dump())


# =========================================================== core merge =====
def test_merges_frida_and_logcat_into_schema_valid_report():
    events = [
        _frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate", summary="app started"),
        _frida("content_provider", 1.2, api="ContentResolver.query", summary="read contacts",
               args={"uri": "content://com.android.contacts"}, attack_hint=["T1636.003"]),
        _frida("telephony", 2.1, api="TelephonyManager.getImei", summary="read IMEI", attack_hint=["T1426"]),
        _frida("ssl_write", 3.0, api="SSL_write", summary="POST contacts to direct IP", pid=4242,
               args={"body_preview": "contacts=[...]&imei=...", "fd": 57},
               net={"host": None, "dst_ip": "45.147.230.10", "dst_port": 443, "decrypted": True,
                    "http": {"method": "POST", "uri": "/gate.php", "req_len": 4096}}),
    ]
    logcat = [
        "07-03 02:00:00.000  1200  1200 I ActivityManager: Start proc 4242:com.test.app/u0a51",
        "07-03 02:00:05.500  4242  4242 D Noise: routine line that must be dropped",
    ]
    r = normalize(_capture(events, logcat=logcat))
    _valid(r)

    assert r.sample_id == "sha256:test"
    assert r.package == "com.test.app"
    assert r.artifacts.pcap == "raw.pcap"
    # 4 frida events + 1 surfaced logcat line ("Start proc"); the noise line is dropped
    assert len(r.events) == 5
    cats = [e.category for e in r.events]
    assert EventCategory.provider_read in cats
    assert EventCategory.device_id in cats      # telephony identity getter
    assert EventCategory.network in cats
    assert EventCategory.process in cats         # logcat "Start proc"


def test_ssl_write_authoritative_binding_preserved():
    # The SSL_write plaintext binding is the differentiator — it must survive normalization verbatim.
    events = [
        _frida("ssl_write", 1.0, api="SSL_write", pid=99,
               args={"body_preview": "contacts=[...]", "fd": 12},
               net={"dst_ip": "45.147.230.10", "dst_port": 443, "decrypted": True}),
    ]
    r = normalize(_capture(events, sensitive=1, activities=2))
    ssl = [e for e in r.events if e.api == "SSL_write"]
    assert len(ssl) == 1
    e = ssl[0]
    assert e.net is not None and e.net.decrypted is True
    assert e.net.dst_ip == "45.147.230.10" and e.net.dst_port == 443
    assert e.pid == 99
    assert "contacts" in e.args.get("body_preview", "")
    assert e.category is EventCategory.network


def test_ssl_write_builds_net_from_args_when_no_net_block():
    # Some hook emissions carry only args (no pre-built net) — the normalizer must still bind + decrypt.
    events = [
        _frida("ssl_write", 1.0,
               args={"dst_ip": "203.0.113.9", "dst_port": 8443, "body_preview": "imei=...",
                     "method": "POST", "uri": "/exfil"}),
    ]
    r = normalize(_capture(events, sensitive=1))
    e = [ev for ev in r.events if ev.category is EventCategory.network][0]
    assert e.api == "SSL_write"                      # defaulted from the ssl_write hook
    assert e.net.decrypted is True                   # ssl_write is authoritative-decrypted
    assert e.net.dst_ip == "203.0.113.9" and e.net.dst_port == 8443
    assert e.net.http is not None and e.net.http.uri == "/exfil" and e.net.http.method == "POST"


# =========================================================== host clock =====
def test_host_clock_stamping_orders_events_and_marks_rel_ts():
    # Deliberately out of order on the wire; the normalizer sorts by host clock and re-sequences.
    events = [
        _frida("ssl_write", 5.0, api="SSL_write", net={"dst_ip": "1.2.3.4", "dst_port": 443, "decrypted": True}),
        _frida("lifecycle", 1.0, source="lifecycle", category="lifecycle", api="onCreate"),
        _frida("content_provider", 3.0, api="ContentResolver.query", args={"uri": "content://sms"}),
    ]
    r = normalize(_capture(events))
    ts = [e.ts for e in r.events]
    assert ts == sorted(ts) == [BASE + 1.0, BASE + 3.0, BASE + 5.0]   # host-clock ordered
    assert [e.seq for e in r.events] == [1, 2, 3]                     # contiguous re-sequence
    # rel_ts is seconds-since-resume, APPROXIMATE (resume_epoch == BASE here)
    assert [round(e.rel_ts, 3) for e in r.events] == [1.0, 3.0, 5.0]


def test_missing_host_ts_falls_back_without_crashing():
    # An event with no clock at all still lands deterministically after the resume epoch.
    events = [
        _frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate"),
        {"hook": "content_provider", "api": "ContentResolver.query", "args": {"uri": "content://sms"}},
    ]
    r = normalize(_capture(events))
    _valid(r)
    assert all(e.ts >= BASE for e in r.events)


# =========================================================== degradations ===
def test_frida_attach_failure_is_tool_failure_not_dormancy():
    # Force Frida-attach failure: we still normalize the logcat/pcap path (plan Verification §2).
    logcat = ["07-03 02:00:00.000 1200 1200 I ActivityManager: Start proc 900:com.test.app/u0a5"]
    cap = _capture([], logcat=logcat, coverage=0.05, activities=1, sensitive=0,
                   tool_status={"frida_attached": False, "pcap_captured": True, "logcat_captured": True})
    r = normalize(cap)
    _valid(r)
    assert Degradation.FRIDA_ATTACH_FAILED in r.run.degradations
    assert degradation_class(Degradation.FRIDA_ATTACH_FAILED) == "tool_failure"
    # the run is degraded but still produced a report from the non-Frida signal path
    assert any(degradation_class(d) == "tool_failure" for d in r.run.degradations)


def test_hook_load_failure_is_parametrized_tool_failure():
    cap = _capture([_frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate")],
                   tool_status={"frida_attached": True, "hooks_failed": ["ssl_write"],
                                "pcap_captured": True, "logcat_captured": True})
    r = normalize(cap)
    assert f"{Degradation.HOOK_LOAD_FAILED}:ssl_write" in r.run.degradations
    assert degradation_class(f"{Degradation.HOOK_LOAD_FAILED}:ssl_write") == "tool_failure"
    assert Degradation.INSTRUMENTATION_INCOMPLETE in r.run.degradations


def test_dormant_run_is_low_coverage_never_clean():
    # App launched + a stimulus tap only, nothing else, low coverage -> low_coverage (inconclusive).
    events = [
        _frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate", summary="app started"),
        _frida("stimulus", 1.0, source="stimulus", category="stimulus", api="monkey.tap",
               summary="tapped; splash only"),
    ]
    r = normalize(_capture(events, coverage=0.05, activities=1, sensitive=0, emulator=False))
    _valid(r)
    assert r.run.coverage < COVERAGE_ADEQUATE
    assert Degradation.LOW_COVERAGE in r.run.degradations
    assert degradation_class(Degradation.LOW_COVERAGE) == "dormancy"
    # honesty invariant: a dormant run is NEVER silently clean — a dormancy degradation is always present
    assert any(degradation_class(d) == "dormancy" for d in r.run.degradations)
    assert Degradation.POSSIBLE_SANDBOX_EVASION not in r.run.degradations  # no evasion signal here


def test_evasive_emulator_probe_is_possible_sandbox_evasion():
    # A recon probe (from anti_evasion.js) + detect-then-exit: emulator_detection_fired is OR'd True.
    events = [
        _frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate"),
        _frida("anti_evasion", 0.4, api="SystemProperties.get", summary="probed ro.kernel.qemu",
               args={"key": "ro.kernel.qemu", "action": "probe_detected"}, attack_hint=["T1633"]),
        _frida("lifecycle", 1.0, source="lifecycle", category="crash", api="System.exit",
               summary="detect-then-exit", attack_hint=["T1633"]),
    ]
    # run_meta says emulator=False; the recon EVENT must still flip it True
    r = normalize(_capture(events, coverage=0.08, activities=1, sensitive=0, emulator=False,
                           stimulations=("grant",)))
    _valid(r)
    assert r.run.emulator_detection_fired is True
    assert Degradation.POSSIBLE_SANDBOX_EVASION in r.run.degradations
    assert degradation_class(Degradation.POSSIBLE_SANDBOX_EVASION) == "dormancy"
    assert Degradation.LOW_COVERAGE not in r.run.degradations   # evasion takes precedence
    # the exit/crash event is preserved for the downstream detect-then-exit scorer path
    assert any(e.category is EventCategory.crash for e in r.events)


def test_exercised_but_silent_is_evasion_not_low_coverage():
    # Adequately exercised (coverage>=threshold) yet zero behaviour == suspicious silence.
    events = [
        _frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate"),
        _frida("stimulus", 1.0, source="stimulus", category="stimulus", api="ui.walk", summary="walked 6 screens"),
    ]
    r = normalize(_capture(events, coverage=0.55, activities=6, sensitive=0, emulator=False))
    _valid(r)
    assert r.run.coverage >= COVERAGE_ADEQUATE
    assert Degradation.POSSIBLE_SANDBOX_EVASION in r.run.degradations
    assert Degradation.LOW_COVERAGE not in r.run.degradations


def test_healthy_run_has_no_dormancy_or_tool_degradations():
    events = [
        _frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate"),
        _frida("content_provider", 1.0, api="ContentResolver.query", args={"uri": "content://sms"}),
        _frida("ssl_write", 2.0, api="SSL_write", net={"dst_ip": "45.147.230.10", "dst_port": 443, "decrypted": True}),
    ]
    r = normalize(_capture(events, coverage=0.72, activities=4, sensitive=5))
    _valid(r)
    assert r.run.degradations == []
    assert r.run.coverage == 0.72


def test_no_network_observed_degradation_when_behaviour_but_no_flow():
    events = [
        _frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate"),
        _frida("content_provider", 1.0, api="ContentResolver.query", args={"uri": "content://contacts"}),
        _frida("telephony", 2.0, api="TelephonyManager.getImei"),
    ]
    r = normalize(_capture(events, coverage=0.5, activities=4, sensitive=2))
    _valid(r)
    # collection happened (provider/device_id) but nothing left the device -> a soft dormancy note
    assert Degradation.NO_NETWORK_OBSERVED in r.run.degradations
    assert degradation_class(Degradation.NO_NETWORK_OBSERVED) == "dormancy"


# =========================================================== taxonomy =======
def test_degradation_taxonomy_classification():
    for d in (Degradation.FRIDA_ATTACH_FAILED, Degradation.INSTRUMENTATION_INCOMPLETE,
              Degradation.PCAP_CAPTURE_FAILED, Degradation.LOGCAT_CAPTURE_FAILED,
              Degradation.TEARDOWN_INCOMPLETE, Degradation.NORMALIZER_FAILED):
        assert degradation_class(d) == "tool_failure"
    for d in (Degradation.LOW_COVERAGE, Degradation.POSSIBLE_SANDBOX_EVASION, Degradation.NO_NETWORK_OBSERVED):
        assert degradation_class(d) == "dormancy"
    assert degradation_class("hook_load_failed:telephony") == "tool_failure"   # parametrized base token
    assert degradation_class("something_unknown") == "other"


# =========================================================== invariant ======
def test_always_returns_valid_report_on_empty_input():
    for bad in ({}, None, {"frida_events": "not-a-list", "run_meta": 5}):
        r = normalize(bad, now=BASE)
        _valid(r)
        assert r.events == []
        assert r.run.degradations  # never silently clean — at least low_coverage


def test_skips_malformed_events_without_crashing():
    events = [
        _frida("ssl_write", 1.0, net={"dst_ip": "1.2.3.4", "dst_port": 443, "decrypted": True}),
        "not-a-dict",
        123,
        {"hook": "content_provider", "host_ts": "not-a-number", "args": {"uri": "content://sms"}},
    ]
    r = normalize(_capture(events, sensitive=2, activities=3))
    _valid(r)
    # the one good SSL_write survives; malformed entries are skipped, flagged as instrumentation-incomplete
    assert any(e.api == "SSL_write" for e in r.events)
    assert Degradation.INSTRUMENTATION_INCOMPLETE in r.run.degradations


def test_always_returns_valid_report_when_merge_raises(monkeypatch):
    def _boom(*_a, **_k):
        raise RuntimeError("synthetic merge failure")

    monkeypatch.setattr(dyn_norm, "_normalize", _boom)
    r = normalize(_capture([_frida("ssl_write", 1.0)]))
    _valid(r)                                            # invariant holds even when merging blows up
    assert Degradation.NORMALIZER_FAILED in r.run.degradations
    assert degradation_class(Degradation.NORMALIZER_FAILED) == "tool_failure"
    assert r.sample_id == "sha256:test"                 # salvaged from the raw capture


def test_normalizer_is_deterministic():
    cap = _capture([
        _frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate"),
        _frida("ssl_write", 2.0, api="SSL_write", net={"dst_ip": "1.2.3.4", "dst_port": 443, "decrypted": True}),
    ])
    a = normalize(cap, now=BASE).model_dump_json()
    b = normalize(cap, now=BASE).model_dump_json()
    assert a == b


def test_coverage_and_confidence_pass_through_and_clamp():
    r = normalize(_capture([_frida("ssl_write", 1.0, net={"dst_ip": "1.2.3.4", "dst_port": 443, "decrypted": True})],
                           coverage=1.4, sensitive=1))  # out-of-range -> clamped to 1.0
    assert 0.0 <= r.run.coverage <= 1.0
    assert r.run.coverage == 1.0
    assert 0.0 <= r.run.dynamic_confidence <= 1.0


def test_raw_capture_coerce_is_total():
    # coerce must never raise regardless of shape
    assert isinstance(RawCapture.coerce(None), RawCapture)
    assert isinstance(RawCapture.coerce({"frida_events": None}), RawCapture)
    assert isinstance(RawCapture.coerce(RawCapture(sample_id="x")), RawCapture)
    assert RawCapture.coerce(42).frida_events == []


# =========================================================== honesty ========
def test_engine_is_fully_ai_free():
    # CLAUDE.md / docs/ai-usage.md: the whole dynamic engine that feeds the deterministic scorer must be
    # AI-free. Everything the scorer consumes (behavior.v1) stays deterministic — no model calls anywhere.
    eng = _REPO_ROOT / "engine" / "dynamic"
    forbidden = ("import openai", "from openai", "chat.completions", "app.ai", "bifrost", "gpt-")
    for py in eng.glob("*.py"):
        src = py.read_text().lower()
        for token in forbidden:
            assert token not in src, f"{py.name}: engine code must not use AI — found {token!r}"
    # the normalizer produces behavior.v1 (which IS scored) — assert it is AI-free, explicitly.
    assert "app.ai" not in (eng / "normalizer.py").read_text().lower()


def test_no_forbidden_65b_string_in_report_or_sources():
    # CLAUDE.md honesty lint: '65B' (repealed IEA §65B) must not appear on any generated artefact.
    r = normalize(_capture([_frida("ssl_write", 1.0, net={"dst_ip": "1.2.3.4", "dst_port": 443, "decrypted": True})]))
    assert "65B" not in r.model_dump_json()
    eng = _REPO_ROOT / "engine" / "dynamic"
    for f in list(eng.glob("*.py")) + list((eng / "hooks").glob("*.js")):
        assert "65B" not in f.read_text(), f"{f.name} must not contain the repealed-section string '65B'"


# =========================================================== dexload (stage-2 recovery) =====
def test_dexload_hook_registered_and_wellformed():
    # the dexload hook recovers a packer/dropper's decrypted stage-2 at runtime — loaded every run.
    from engine.dynamic.analyzer import HOOK_DIR, HOOK_ORDER
    assert "dexload" in HOOK_ORDER
    js = (HOOK_DIR / "dexload.js").read_text()
    # DEFAULT = the PROVEN Java-classloader path only. The native ART-loader DEX-dump + System.load hooks are
    # DEFERRED (preserved in git c98ab90): they sit on the app's startup hot path and stall a packed app before
    # its C2 call — VERIFIED: with them loaded the ICICI rootsec-c77fc capture is LOST. The Java classloader
    # coverage below is the safe, capture-preserving set (still catches an InMemoryDexClassLoader stage-2).
    for marker in ("code_load", "T1407", "InMemoryDexClassLoader", "install()",
                   "DexClassLoader", "PathClassLoader", "DexFile.loadDex", "in_memory"):
        assert marker in js, marker
    assert "65B" not in js


def test_dexload_event_normalizes_to_code_load():
    r = normalize(_capture([_frida("dexload", 4.0, api="InMemoryDexClassLoader.<init>",
                                   summary="runtime code load: decrypted stage-2", attack_hint=["T1407"])]))
    assert any(e.category is EventCategory.code_load for e in r.events)


def test_dexload_native_in_memory_dump_normalizes_to_code_load():
    # The native ART-loader path (libdexfile.so OpenCommon) dumps the decrypted dex out of memory and
    # emits a code_load event carrying the recovered size, dex magic, and the guest dump path — all of
    # which must survive normalization verbatim for the examiner to pick up the stage-2 lead.
    ev = _frida("dexload", 4.0,
                api="libdexfile.so!_ZN3art13DexFileLoader10OpenCommonEPKhm",
                category="code_load",
                summary="runtime stage-2 DEX recovered (982040 bytes, magic 6465780a30333500)",
                args={"size": 982040, "magic": "6465780a30333500", "in_memory": True,
                      "recover": "dump this buffer", "dex_path": "/data/local/tmp/stage2_1.dex"},
                attack_hint=["T1407"])
    r = normalize(_capture([ev], sensitive=1))
    code = [e for e in r.events if e.category is EventCategory.code_load]
    assert len(code) == 1
    e = code[0]
    assert e.args.get("in_memory") is True
    assert e.args.get("dex_path") == "/data/local/tmp/stage2_1.dex"
    assert e.args.get("size") == 982040
    assert "T1407" in e.attack_hint


# ===================================================== STIMULATE wiring =====
class _WireBackend:
    name = "fake"


def test_stimulate_runs_the_deterministic_stimulator(tmp_path):
    """`_stimulate()` folds the deterministic stimulator's steps into the timeline (AI-free)."""
    import types

    from engine.dynamic.analyzer import DynamicAnalyzer, State
    from engine.dynamic.stimulator import StimStep

    from app.tracing import bind_case_dir, new_trace

    new_trace("wire")
    bind_case_dir(tmp_path)
    a = DynamicAnalyzer("sha256:x", "com.x", backend=_WireBackend(), work_dir=tmp_path)
    a.stimulator = types.SimpleNamespace(run=lambda backend: [StimStep("grant", "READ_SMS", BASE + 1.0)])
    a.state = State.INSTRUMENT        # STIMULATE follows INSTRUMENT (install moved before instrument)
    a._stimulate()
    assert [e["api"] for e in a._frida_events] == ["grant"]         # deterministic step in the timeline
    assert a._run_meta["stimulations"] == ["grant"]


# ================================================= full end-to-end (mocked backend) =====
class _E2EBackend:
    """No-op backend: every EmulatorBackend method succeeds trivially, so `run()` exercises the WHOLE
    state machine (PROVISION..COLLECT) and emits a `behavior.v1` report without a real emulator."""

    name = "native_hvf"
    SAFE_FOR_REAL_MALWARE = False

    def provision(self, snapshot): pass
    def boot(self): pass
    def install(self, apk): pass
    def adb_shell(self, *a): return ""
    def screencap(self): return b""
    def emu_console(self, *a): return ""
    def start_capture(self, pcap, logcat): pass
    def stop_capture(self): pass
    def attach_frida(self, package, scripts, on_message): pass
    def pull_logcat(self): return []
    def revert(self): pass
    def teardown(self): pass


def test_full_run_end_to_end_dev_observe_emits_behavior_json(tmp_path, monkeypatch):
    from engine.dynamic.analyzer import DynamicAnalyzer
    from engine.dynamic.network import EgressPolicy

    from app.config import Settings
    from app.tracing import bind_case_dir, new_trace

    monkeypatch.setattr("app.config.get_settings", lambda: Settings(enable_dynamic=True))
    new_trace("e2e")
    bind_case_dir(tmp_path)

    a = DynamicAnalyzer("sha256:e2e", "com.demo.app", backend=_E2EBackend(), work_dir=tmp_path,
                        egress_policy=EgressPolicy.DEV_OBSERVE, window_sec=0)   # no dwell in the mocked test
    report = a.run(tmp_path / "app.apk")

    assert report.schema_version == "behavior.v1"
    assert report.package == "com.demo.app"
    assert a.state.value in ("TEARDOWN", "DONE")          # the machine ran clean to the end
    assert any(s == "grant" for s in a._run_meta.get("stimulations", []))   # stimulation actually fired


def test_dev_observe_refused_on_a_malware_backend(monkeypatch):
    from engine.dynamic.analyzer import DynamicAnalyzer
    from engine.dynamic.backends import DynamicEngineError
    from engine.dynamic.network import EgressPolicy

    from app.config import Settings

    monkeypatch.setattr("app.config.get_settings", lambda: Settings(enable_dynamic=True))

    class _Malware:
        name = "linux_kvm"
        SAFE_FOR_REAL_MALWARE = True

    with pytest.raises(DynamicEngineError):   # no-containment policy on a real-malware backend => refuse
        DynamicAnalyzer("sha256:x", "com.x", backend=_Malware(), egress_policy=EgressPolicy.DEV_OBSERVE)


# ============================== single-session ordering + anti-evasion negotiation (P3) =====
# These exercise the analyzer's control flow directly (no live emulator): the state machine ORDER
# (install -> instrument -> stimulate), the grant-before-spawn fix living in INSTALL, and the
# hook-config negotiation that keeps anti_evasion's spoofs OFF until the engine asks for them.
class _FakeScript:
    """Stand-in for a Frida `Script` handle: records every posted `hook_config` message."""

    def __init__(self) -> None:
        self.posts: list[dict] = []

    def post(self, message: dict) -> None:
        self.posts.append(message)


class _RecordingBackend:
    """Records the ORDER of the engine's device calls (install / grants / Frida spawn / stimulation) so we
    can assert install->instrument->stimulate and grant-before-spawn without a live emulator. `attach_frida`
    exposes a fake Frida handle bag (like `_AdbBackend._frida`) so the hook-config negotiation has a script
    to post to."""

    name = "native_hvf"
    SAFE_FOR_REAL_MALWARE = False

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self._frida: dict = {}

    def provision(self, snapshot): self.calls.append(("provision",))
    def boot(self): self.calls.append(("boot",))
    def install(self, apk): self.calls.append(("install",))
    def screencap(self): return b""
    def start_capture(self, pcap, logcat): self.calls.append(("start_capture",))
    def stop_capture(self): pass

    def adb_shell(self, *a):
        self.calls.append(("adb_shell", *a))
        return ""

    def emu_console(self, *a):
        self.calls.append(("emu_console", *a))
        return ""

    def attach_frida(self, package, scripts, on_message):
        self.calls.append(("attach_frida",))
        self._frida = {"pid": 4242, "scripts": [_FakeScript()]}   # what the bindings path leaves behind

    def pull_logcat(self): return []
    def revert(self): pass
    def teardown(self): pass


class _HandleBackend:
    """Backend exposing a pre-populated Frida handle bag, to unit-test `_negotiate_hook_config` in isolation.
    `has_handles=False` mimics the CLI-fallback / code-only path (no live scripts to post to)."""

    name = "native_hvf"
    SAFE_FOR_REAL_MALWARE = False

    def __init__(self, scripts=None, has_handles: bool = True) -> None:
        if has_handles:
            self._frida = {"pid": 4242, "scripts": list(scripts or [])}


def test_state_machine_orders_install_before_instrument_then_stimulate():
    # STIMULATE must come strictly AFTER INSTRUMENT (spawn->hook->resume->stimulate), and INSTALL before
    # INSTRUMENT (grant-before-spawn + absorb install churn before the authoritative Frida spawn).
    from engine.dynamic.analyzer import _TRANSITIONS, State

    assert _TRANSITIONS[State.BOOT] is State.INSTALL
    assert _TRANSITIONS[State.INSTALL] is State.INSTRUMENT      # install precedes the Frida spawn
    assert _TRANSITIONS[State.INSTRUMENT] is State.STIMULATE    # stimulation lands on the hooked process
    assert _TRANSITIONS[State.STIMULATE] is State.CAPTURE


def test_install_grants_all_perms_while_stopped_and_never_spawns(tmp_path):
    # The grant-before-spawn fix: INSTALL grants every runtime perm while the app is force-stopped, so the
    # later Frida `-f` spawn isn't orphaned by a pm-grant-induced restart. No Frida spawn happens in INSTALL.
    from engine.dynamic.analyzer import DynamicAnalyzer, State
    from engine.dynamic.stimulator import GRANTABLE_PERMISSIONS

    b = _RecordingBackend()
    a = DynamicAnalyzer("sha256:i", "com.x", backend=b, work_dir=tmp_path)
    a.state = State.BOOT                                        # INSTALL follows BOOT
    a._install(tmp_path / "app.apk")

    granted = {c[4] for c in b.calls if c[:3] == ("adb_shell", "pm", "grant")}   # (…, pm, grant, pkg, PERM)
    assert granted >= set(GRANTABLE_PERMISSIONS)               # every runtime perm granted...
    force = [k for k, c in enumerate(b.calls) if c[:3] == ("adb_shell", "am", "force-stop")]
    grant = [k for k, c in enumerate(b.calls) if c[:3] == ("adb_shell", "pm", "grant")]
    assert force and grant and min(force) < min(grant)         # ...while the app is force-stopped (stopped)
    assert all(c[0] != "attach_frida" for c in b.calls)        # the Frida spawn is NOT here — it's INSTRUMENT


def test_analyzer_wires_package_into_default_backend_for_fresh_install():
    # The full-engine path must arm the PROVEN uninstall-before-install: the analyzer threads its package
    # into the backend it constructs (not just the runner script), so `install()` runs fresh (not legacy
    # `-r`). net_urls' C2 capture depends on this — a stale first-run install never re-registers ("0 events").
    from engine.dynamic.analyzer import DynamicAnalyzer

    a = DynamicAnalyzer("sha256:deadbeefcafe", "com.evil.app")   # default native_hvf backend via make_backend
    assert a.backend.package == "com.evil.app"                   # package reached the backend => fresh install


def test_full_run_orders_install_instrument_stimulate_and_negotiates(tmp_path, monkeypatch):
    from engine.dynamic.analyzer import DynamicAnalyzer
    from engine.dynamic.network import EgressPolicy
    from engine.dynamic.stimulator import GRANTABLE_PERMISSIONS

    from app.config import Settings
    from app.tracing import bind_case_dir, new_trace

    monkeypatch.setattr("app.config.get_settings", lambda: Settings(enable_dynamic=True))
    new_trace("order")
    bind_case_dir(tmp_path)

    b = _RecordingBackend()
    a = DynamicAnalyzer("sha256:ord", "com.demo.app", backend=b, work_dir=tmp_path,
                        egress_policy=EgressPolicy.DEV_OBSERVE, window_sec=0)   # no dwell in the mocked run
    a.run(tmp_path / "app.apk")

    names = [c[0] for c in b.calls]
    i_install = names.index("install")
    i_attach = names.index("attach_frida")
    assert i_install < i_attach                                # INSTALL runs before the INSTRUMENT Frida spawn

    grant_ix = [k for k, c in enumerate(b.calls) if c[:3] == ("adb_shell", "pm", "grant")]
    force_ix = [k for k, c in enumerate(b.calls) if c[:3] == ("adb_shell", "am", "force-stop")]
    monkey_ix = [k for k, c in enumerate(b.calls) if c[:2] == ("adb_shell", "monkey")]
    # grant-before-spawn: ALL runtime perms are granted (while force-stopped) BEFORE the Frida spawn. The
    # stimulator re-grants the same set later (a harmless idempotent no-op) — hence we check the pre-spawn set.
    granted_before_spawn = {c[4] for k, c in enumerate(b.calls)   # (…, pm, grant, pkg, PERM)
                            if c[:3] == ("adb_shell", "pm", "grant") and k < i_attach}
    assert granted_before_spawn >= set(GRANTABLE_PERMISSIONS)
    assert force_ix and grant_ix and min(force_ix) < min(grant_ix)
    # STIMULATE strictly AFTER INSTRUMENT: the deterministic monkey fires on the already-hooked process.
    assert monkey_ix and min(monkey_ix) > i_attach
    # the negotiation ran after attach: the just-loaded hooks were handed the (empty -> spoofs OFF) bypass set.
    assert b._frida["scripts"][0].posts == [{"type": "hook_config", "bypasses": []}]
    assert a._run_meta["enabled_bypasses"] == []


def test_instrument_negotiates_hook_config_after_attach(tmp_path):
    # `_instrument` must attach FIRST, then post the enabled-bypass set onto the just-loaded scripts.
    from engine.dynamic.analyzer import BYPASS_CERT_UNPINNING, DynamicAnalyzer, State

    b = _RecordingBackend()
    a = DynamicAnalyzer("sha256:in", "com.x", backend=b, work_dir=tmp_path, bypasses={BYPASS_CERT_UNPINNING})
    a.state = State.INSTALL                                     # INSTRUMENT follows INSTALL
    a._instrument(tmp_path / "app.apk")

    assert a._tool_status["frida_attached"] is True
    assert b._frida["scripts"][0].posts == [{"type": "hook_config", "bypasses": ["cert_unpinning"]}]


def test_negotiate_hook_config_posts_enabled_bypasses(tmp_path):
    from engine.dynamic.analyzer import BYPASS_CERT_UNPINNING, BYPASS_EMULATOR_PROPS, DynamicAnalyzer

    s1, s2 = _FakeScript(), _FakeScript()
    a = DynamicAnalyzer("sha256:n", "com.x", backend=_HandleBackend(scripts=[s1, s2]), work_dir=tmp_path,
                        bypasses={BYPASS_EMULATOR_PROPS, BYPASS_CERT_UNPINNING})
    a._negotiate_hook_config()

    expected = {"type": "hook_config", "bypasses": ["cert_unpinning", "emulator_props"]}   # sorted set
    assert s1.posts == [expected] and s2.posts == [expected]   # posted to every loaded script
    assert a._run_meta["enabled_bypasses"] == ["cert_unpinning", "emulator_props"]


def test_negotiate_hook_config_defaults_to_spoofs_off(tmp_path):
    # No bypass requested -> the hooks are told to keep every spoof OFF (cooperative apps untouched).
    from engine.dynamic.analyzer import DynamicAnalyzer

    s = _FakeScript()
    a = DynamicAnalyzer("sha256:n", "com.x", backend=_HandleBackend(scripts=[s]), work_dir=tmp_path)
    a._negotiate_hook_config()

    assert s.posts == [{"type": "hook_config", "bypasses": []}]
    assert a._run_meta["enabled_bypasses"] == []


def test_unknown_bypasses_are_dropped_at_construction(tmp_path):
    from engine.dynamic.analyzer import BYPASS_ROOT, DynamicAnalyzer

    a = DynamicAnalyzer("sha256:n", "com.x", backend=_HandleBackend(scripts=[_FakeScript()]),
                        work_dir=tmp_path, bypasses={BYPASS_ROOT, "totally_bogus"})
    assert a.bypasses == {BYPASS_ROOT}                          # a typo can't masquerade as an enabled bypass
    a._negotiate_hook_config()
    assert a._run_meta["enabled_bypasses"] == ["root"]


def test_negotiate_hook_config_survives_backend_without_script_handles(tmp_path):
    # CLI-fallback / code-only backend: no live handles -> negotiation is a safe no-op but still records intent.
    from engine.dynamic.analyzer import BYPASS_DEBUGGER, DynamicAnalyzer

    a = DynamicAnalyzer("sha256:n", "com.x", backend=_HandleBackend(has_handles=False),
                        work_dir=tmp_path, bypasses={BYPASS_DEBUGGER})
    a._negotiate_hook_config()                                 # must NOT raise
    assert a._run_meta["enabled_bypasses"] == ["debugger"]


# ============================== anti_evasion.js: OPT-IN (startup interference), always-on recon (P3) =====
def test_anti_evasion_is_opt_in_not_in_default_hook_order():
    from engine.dynamic.analyzer import ANTI_EVASION_HOOK, HOOK_ORDER

    # its always-on File.exists/SystemProperties observers stall a packed app's startup before it reaches its
    # C2 call (VERIFIED: loading it LOSES the ICICI rootsec-c77fc capture) — so it is OUT of the default set.
    assert "anti_evasion" not in HOOK_ORDER
    assert ANTI_EVASION_HOOK == "anti_evasion"


def test_anti_evasion_loaded_only_when_a_bypass_is_requested(tmp_path):
    from engine.dynamic.analyzer import BYPASS_DEBUGGER, DynamicAnalyzer

    no_bypass = DynamicAnalyzer("sha256:n", "com.x", backend=_HandleBackend(has_handles=False),
                                work_dir=tmp_path)
    assert "anti_evasion" not in [n for n, _ in no_bypass._load_hooks()]   # proven capture protected
    with_bypass = DynamicAnalyzer("sha256:n", "com.x", backend=_HandleBackend(has_handles=False),
                                  work_dir=tmp_path, bypasses={BYPASS_DEBUGGER})
    assert "anti_evasion" in [n for n, _ in with_bypass._load_hooks()]     # opt-in appended


def test_anti_evasion_spoofs_gated_off_by_default():
    from engine.dynamic.analyzer import HOOK_DIR, KNOWN_BYPASSES

    js = (HOOK_DIR / "anti_evasion.js").read_text()
    assert "var CONFIG" in js                                  # the runtime spoof gate exists
    for flag in KNOWN_BYPASSES:                                # every spoof DEFAULTS OFF
        assert f"{flag}: false" in js, f"{flag} must default OFF"
        assert f"CONFIG.{flag}" in js, f"{flag} spoof must be gated behind its CONFIG flag"
    assert "recv('hook_config'" in js                          # the negotiation channel the analyzer posts to
    assert "65B" not in js


def test_anti_evasion_recon_reporting_is_always_on():
    from engine.dynamic.analyzer import HOOK_DIR

    js = (HOOK_DIR / "anti_evasion.js").read_text()
    # observing a probe is safe and unconditional -> category recon + T1633, independent of any spoof flag.
    assert "category: 'recon'" in js and "T1633" in js
    for observer in ("reportProbe('SystemProperties.get'", "reportProbe('File.exists'",
                     "reportProbe('Debug.isDebuggerConnected'"):
        assert observer in js, observer


def test_anti_evasion_cert_unpinning_present_and_gated():
    from engine.dynamic.analyzer import HOOK_DIR

    js = (HOOK_DIR / "anti_evasion.js").read_text()
    # a cert-unpinning bypass exists (droppers/pinning defeat passive capture) behind the same toggle.
    for marker in ("CertificatePinner", "TrustManagerImpl", "cert_unpinning"):
        assert marker in js, marker
    # honest audit: each applied bypass is logged as a stimulus step (NOT recon -> won't flip emulator_fired).
    assert "reportBypass" in js and "category: 'stimulus'" in js


def test_anti_evasion_applied_bypass_is_stimulus_not_sample_probe():
    # The honesty split: a bypass WE applied (reportBypass -> category='stimulus') must NOT read as the
    # sample fingerprinting the sandbox — it must not flip emulator_detection_fired nor count as behaviour.
    # (A genuine probe, category 'recon', still does — see test_evasive_emulator_probe_*.) This validates the
    # category choice end-to-end through the real normalizer, so the applied-bypass audit stays out of scoring.
    events = [
        _frida("lifecycle", 0.0, source="lifecycle", category="lifecycle", api="onCreate"),
        _frida("anti_evasion", 0.5, source="stimulus", category="stimulus", api="bypass.configure",
               summary="bypass applied: cert_unpinning", args={"action": "bypass_applied"}),
        _frida("ssl_write", 1.0, api="SSL_write",
               net={"dst_ip": "45.147.230.10", "dst_port": 443, "decrypted": True}),
    ]
    r = normalize(_capture(events, coverage=0.6, activities=4, sensitive=3, emulator=False))
    _valid(r)
    assert r.run.emulator_detection_fired is False             # an applied bypass is NOT a sample probe
    assert Degradation.POSSIBLE_SANDBOX_EVASION not in r.run.degradations
    bypass = [e for e in r.events if e.api == "bypass.configure"]
    assert len(bypass) == 1 and bypass[0].category is EventCategory.stimulus   # auditable, not behaviour

"""`DynamicAnalyzer` — the dynamic-engine state machine.

Drives one sample through PROVISION → BOOT → INSTALL → INSTRUMENT → STIMULATE → CAPTURE → COLLECT →
TEARDOWN over an `EmulatorBackend`, under an `OFFLINE_SINKHOLE` `NetworkController`, and hands the raw
capture to `normalizer.normalize()` to produce the frozen `behavior.v1` `BehaviorReport`.

Ordering is load-bearing: INSTALL runs BEFORE INSTRUMENT (grant runtime perms while the app is stopped,
absorb the install/compile churn) so the single Frida spawn in INSTRUMENT is the authoritative launch of
the payload; STIMULATE runs strictly AFTER INSTRUMENT (spawn → hook → resume → stimulate) so every poke
lands on an already-instrumented, live process.

Design invariants (mirrors plan §3):
  * **Always emit a schema-valid `behavior.json` + a closeable `raw.pcap`.** A tool failure degrades
    the run (recorded in `degradations[]` as tool-FAILURE), it does not wedge the pipeline.
  * **Fail-closed containment.** The pre-detonation egress assertion runs BEFORE install/detonation;
    an `EgressBreach` aborts the whole run (the one thing that is NOT swallowed into a report).
  * **Host-clock stamping originates here** — `_on_message` stamps `host_ts = time.time()` at receipt
    for every Frida `send()`, which becomes `behavior.v1`'s authoritative `ts`.
  * **Reversible + non-orphaning.** TEARDOWN always runs (revert snapshot, reap the tracked qemu PID);
    a worker kill must never orphan the emulator (a supervisor process owns it in production).

⚠️ CODE-ONLY IN THIS BUILD: `run()` gates on `require_dynamic_enabled()` and never executes here; the
tested unit is `normalizer.py`.
"""
from __future__ import annotations

import time
from collections.abc import Iterable
from datetime import UTC
from enum import Enum
from pathlib import Path
from typing import Any

from engine.dynamic.backends import (
    DynamicEngineError,
    _BaseBackend,
    make_backend,
    require_dynamic_enabled,
)
from engine.dynamic.network import EgressBreach, EgressPolicy, NetworkController
from engine.dynamic.normalizer import Degradation, RawCapture, normalize
from engine.dynamic.stimulator import Stimulator

from app.schemas import BehaviorReport
from app.tracing import log_event, stage

# The hook scripts loaded into every run; `ssl_write` is the star (plaintext pre-encryption).
HOOK_DIR = Path(__file__).resolve().parent / "hooks"
HOOK_ORDER = (
    "ssl_write",          # ⭐ plaintext before encryption — the differentiator (SSL_write/SSL_read exports)
    "net_urls",
    "telephony",
    "content_provider",
    "dexload",            # recover the packer/dropper's decrypted stage-2 at runtime (code_load, T1407)
    # This is EXACTLY the PROVEN run_frida_capture hook set. anti_evasion is OPT-IN because — VERIFIED against
    # the live ICICI rootsec-c77fc capture — its always-on File.exists/SystemProperties observers on the hot
    # startup Java path stall a packed app enough that it never reaches its C2 call, so loading it by default
    # LOSES the capture. It is appended per-sample only when a bypass is requested (bypasses=). See _load_hooks.
)
ANTI_EVASION_HOOK = "anti_evasion"    # opt-in: appended when bypasses are requested

# Clean pre-stimulation dwell (seconds). After the Frida spawn we let the app's OWN startup run UNTOUCHED for
# this long before any grant/monkey/uiautomator churn — a first-run C2 registration (e.g. Firebase FID) fires
# in the first seconds and the stimulator's process churn otherwise disrupts it. run_frida_capture (no
# stimulation, clean dwell) proves this is what actually captures the ICICI rootsec-c77fc C2. Counts toward
# window_sec, so the later capture dwell shortens by the same amount (no net window increase).
SETTLE_SEC = 25

# ── anti_evasion bypass toggles ───────────────────────────────────────────────────────────────────
# Spoofs the engine can enable PER SAMPLE via the post-attach hook-config negotiation. Every one DEFAULTS
# OFF (the probe observers still run always-on); the analyzer turns on only what a given sample needs, so a
# cooperative app is never tripped by an unrequested spoof. Names MUST match the CONFIG keys in
# hooks/anti_evasion.js.
BYPASS_EMULATOR_PROPS = "emulator_props"   # SystemProperties / Build / qemu-file / operator emulator tells
BYPASS_ROOT = "root"                       # hide su / Magisk root indicators
BYPASS_DEBUGGER = "debugger"               # Debug.isDebuggerConnected -> false
BYPASS_CERT_UNPINNING = "cert_unpinning"   # neutralise TLS pinning (OkHttp / Conscrypt) for passive capture
KNOWN_BYPASSES: frozenset[str] = frozenset({
    BYPASS_EMULATOR_PROPS, BYPASS_ROOT, BYPASS_DEBUGGER, BYPASS_CERT_UNPINNING,
})


class State(Enum):
    INIT = "INIT"
    PROVISION = "PROVISION"
    BOOT = "BOOT"
    INSTRUMENT = "INSTRUMENT"
    INSTALL = "INSTALL"
    STIMULATE = "STIMULATE"
    CAPTURE = "CAPTURE"
    COLLECT = "COLLECT"
    TEARDOWN = "TEARDOWN"
    DONE = "DONE"
    ABORTED = "ABORTED"


# The only legal forward transitions — a strict linear machine (plus ABORT from anywhere).
_TRANSITIONS: dict[State, State] = {
    State.INIT: State.PROVISION,
    State.PROVISION: State.BOOT,
    State.BOOT: State.INSTALL,
    State.INSTALL: State.INSTRUMENT,
    State.INSTRUMENT: State.STIMULATE,
    State.STIMULATE: State.CAPTURE,
    State.CAPTURE: State.COLLECT,
    State.COLLECT: State.TEARDOWN,
    State.TEARDOWN: State.DONE,
}


class DynamicAnalyzer:
    """One instance == one sample run. Not reused; construct fresh per job."""

    def __init__(
        self,
        sample_id: str,
        package: str,
        *,
        backend: _BaseBackend | None = None,
        backend_name: str = "native_hvf",
        snapshot: str = "golden",
        window_sec: int = 120,
        work_dir: str | Path = ".",
        evidence_store_addr: tuple[str, int] | None = None,
        egress_policy: EgressPolicy = EgressPolicy.OFFLINE_SINKHOLE,
        bypasses: Iterable[str] = (),
    ) -> None:
        self.sample_id = sample_id
        self.package = package
        self.snapshot = snapshot
        self.window_sec = window_sec
        self.work_dir = Path(work_dir)
        # Thread `package` into the backend we construct so `install()` runs its PROVEN
        # uninstall-before-install (fresh=True) instead of legacy `-r` — the net_urls C2 capture
        # depends on a clean re-install re-firing first-run registration (see backends.make_backend).
        self.backend = backend or make_backend(
            backend_name, avd_name=f"c2_{sample_id[:8]}", package=package)
        # DEV_OBSERVE (no containment) is for BENIGN samples on a non-malware backend ONLY — never let it
        # anywhere near a backend that can run real malware (fail-safe: unknown backend => refuse).
        if egress_policy is EgressPolicy.DEV_OBSERVE and getattr(self.backend, "SAFE_FOR_REAL_MALWARE", True):
            raise DynamicEngineError(
                f"DEV_OBSERVE (no containment) refused on real-malware backend {self.backend.name!r}; "
                "use OFFLINE_SINKHOLE")
        self.network = NetworkController(policy=egress_policy, evidence_store_addr=evidence_store_addr)
        self.stimulator = Stimulator(package=package, window_sec=window_sec)
        # Anti-evasion SPOOFS to enable for THIS sample (default: none — the probe observers still run
        # always-on). Unknown names are dropped so a typo can't masquerade as an enabled bypass. The set is
        # posted to the hooks after attach (see `_negotiate_hook_config`); it is a COVERAGE lever only and
        # never reaches scoring.
        requested = frozenset(bypasses)
        self.bypasses = requested & KNOWN_BYPASSES
        for unknown in sorted(requested - KNOWN_BYPASSES):
            log_event("dynamic_analyzer", "unknown_bypass_ignored", bypass=unknown)

        self.state = State.INIT
        self._frida_events: list[dict[str, Any]] = []
        self._run_meta: dict[str, Any] = {
            "backend": self.backend.name,
            "egress_policy": self.network.policy.value,
            "analysis_window_sec": window_sec,
            "abi": _BaseBackend.ABI,
        }
        self._tool_status: dict[str, Any] = {
            "frida_attached": False, "hooks_loaded": [], "hooks_failed": [],
            "pcap_captured": False, "logcat_captured": False, "teardown_ok": False,
        }

    # ================================================================= driver
    def run(self, apk_path: str | Path) -> BehaviorReport:
        """Run the full state machine and return a `behavior.v1` `BehaviorReport`.

        Code-only in this build (gated). The structure encodes the always-emit-a-report invariant:
        the detonation body is guarded, TEARDOWN + COLLECT always execute, and only an `EgressBreach`
        (containment failure) propagates instead of degrading into a report.
        """
        require_dynamic_enabled()
        started = time.time()
        self._run_meta["started_at"] = _iso(started)
        self._run_meta.setdefault("app_resume_epoch", started)
        raw = self._raw()

        try:
            self._provision()
            self._boot()
            self._install(apk_path)        # heavy: may churn processes (reinstall + compile -f). Must precede the Frida spawn.
            self._instrument(apk_path)     # Frida spawn here is the *authoritative launch* of the payload process we hook.
            self._settle()                 # CLEAN dwell FIRST: let the app's own startup C2 fire before stimulation churn.
            self._stimulate()
            self._capture()
        except EgressBreach:
            # containment failed → fail closed. Do NOT bury this in a report; the job aborts.
            self.state = State.ABORTED
            self._teardown()
            raise
        except Exception as exc:  # any tool failure degrades, never wedges the pipeline
            log_event("dynamic_analyzer", "stage_failed", state=self.state.value, error=repr(exc))
            self._degrade(Degradation.INSTRUMENTATION_INCOMPLETE, f"{self.state.value}:{exc!r}")
        finally:
            self._collect(raw)
            self._teardown()

        return normalize(raw)

    # ================================================================= states
    def _provision(self) -> None:
        self._to(State.PROVISION)
        with stage("dynamic.provision", sample=self.sample_id):
            # sinkhole up + PROVE containment before anything runs (fail-closed)
            self.network.configure()
            self.network.assert_egress_fail_closed()
            self.backend.provision(self.snapshot)

    def _boot(self) -> None:
        self._to(State.BOOT)
        with stage("dynamic.boot", sample=self.sample_id):
            self.backend.boot()

    def _instrument(self, apk_path: str | Path) -> None:
        self._to(State.INSTRUMENT)
        with stage("dynamic.instrument", sample=self.sample_id):
            pcap = self.work_dir / "raw.pcap"
            logcat = self.work_dir / "logcat.txt"
            self.backend.start_capture(pcap, logcat)
            self._tool_status["pcap_captured"] = True
            self._tool_status["logcat_captured"] = True
            scripts = self._load_hooks()
            self.backend.attach_frida(self.package, scripts, self._on_message)
            self._tool_status["frida_attached"] = True
            self._negotiate_hook_config()  # post the enabled-bypass set to the hooks (spoofs default OFF)
            # Record the concrete pid we bound to (if the backend captured it). This is the diagnostic
            # for "Frida attached the wrong process after engine churn".
            frida_meta = getattr(self.backend, "_frida", None) or {}
            if frida_meta.get("pid"):
                self._run_meta["frida_attached_pid"] = frida_meta["pid"]

    def _settle(self) -> None:
        """CLEAN pre-stimulation dwell (SETTLE_SEC): let the app's OWN startup run untouched so a first-run C2
        registration (e.g. Firebase FID) fires before the stimulator's grant/monkey/uiautomator churn perturbs
        it. run_frida_capture (no stimulation, clean dwell) is what actually captures the ICICI rootsec-c77fc
        C2; the Frida hooks deliver on their own thread during this sleep, and it counts toward window_sec."""
        with stage("dynamic.settle", sample=self.sample_id):
            time.sleep(min(self.window_sec, SETTLE_SEC))

    def _install(self, apk_path: str | Path) -> None:
        self._to(State.INSTALL)
        with stage("dynamic.install", sample=self.sample_id):
            self.backend.install(apk_path)
            # AOT-compile NOW so the first Frida spawn isn't disrupted by an on-demand dex2oat that
            # replaces the app process mid-launch. The forced compile itself often force-stops the
            # package (and package manager side effects can start transient procs). We settle here
            # so that attach_frida's clean "frida -f" spawn is the one that actually runs the payload.
            if self.package:
                try:
                    self.backend.adb_shell("cmd", "package", "compile", "-m", "speed", "-f", self.package)
                except Exception as exc:  # noqa: BLE001 — best-effort; a compile failure must not abort
                    log_event("dynamic_analyzer", "precompile_skipped", error=repr(exc))
            # Absorb the churn from install + forced compile. The Frida spawn in INSTRUMENT must be
            # the stable process we bind to (see backends.attach_frida and the 22:05 pid-2390 vs 3242 case).
            try:
                self.backend.adb_shell("am", "force-stop", self.package)
                time.sleep(0.7)
            except Exception as exc:  # noqa: BLE001
                log_event("dynamic_analyzer", "post_install_force_stop_skipped", error=repr(exc))
            # Grant runtime perms NOW, while the app is STOPPED, so the Frida `-f` spawn in INSTRUMENT
            # isn't orphaned by a pm-grant-induced app RESTART mid-capture — that relaunched the app on a
            # fresh, un-hooked pid and killed net_urls (the firebase/rootsec C2 call). The app phones home
            # on its own launch under Frida; the stimulator's later grant is then a harmless no-op.
            if self.package:
                from engine.dynamic.stimulator import GRANTABLE_PERMISSIONS
                for perm in GRANTABLE_PERMISSIONS:
                    try:
                        self.backend.adb_shell("pm", "grant", self.package, perm)
                    except Exception:  # noqa: BLE001 — a perm the app doesn't declare; skip it
                        pass

    def _stimulate(self) -> None:
        self._to(State.STIMULATE)
        with stage("dynamic.stimulate", sample=self.sample_id):
            steps = self.stimulator.run(self.backend)                       # deterministic baseline
            self._frida_events.extend(step.as_event() for step in steps)
            self._run_meta["stimulations"] = [s.kind for s in steps]
            self._run_meta["activities_exercised"] = self._run_meta.get("activities_exercised", 0)

    def _capture(self) -> None:
        self._to(State.CAPTURE)
        with stage("dynamic.capture", sample=self.sample_id):
            # DWELL: keep the app RUNNING for the rest of the analysis window so slow/packed apps finish
            # unpacking + bootstrapping and condition-gated payloads fire. The Frida hooks deliver events
            # on their own thread during this sleep (they accumulate in self._frida_events). Then CLOSE
            # the pcap. Without this the run ended the instant stimulation did (~7s) — no time to detonate.
            elapsed = time.time() - self._run_meta.get("app_resume_epoch", time.time())
            time.sleep(max(0.0, self.window_sec - elapsed))
            self.backend.stop_capture()

    def _collect(self, raw: RawCapture) -> None:
        # runs even after a mid-run failure — gather whatever we have (invariant: always emit)
        try:
            self.state = State.COLLECT
            with stage("dynamic.collect", sample=self.sample_id):
                self.backend.stop_capture()  # idempotent — guarantee the pcap is closed
                logcat = self.backend.pull_logcat()
                raw.logcat_lines = logcat
                raw.frida_events = self._frida_events
                self._tool_status["logcat_captured"] = bool(logcat) or self._tool_status["logcat_captured"]
                raw.artifacts = {"pcap": str(self.work_dir / "raw.pcap"), "logcat": str(self.work_dir / "logcat.txt")}
        except Exception as exc:  # collection itself must never raise past here
            log_event("dynamic_analyzer", "collect_failed", error=repr(exc))
            self._degrade(Degradation.INSTRUMENTATION_INCOMPLETE, f"collect:{exc!r}")

    def _teardown(self) -> None:
        # ALWAYS reverts + reaps; a worker kill must not orphan the emulator
        try:
            self.state = State.TEARDOWN
            with stage("dynamic.teardown", sample=self.sample_id):
                self.backend.revert()
                self.backend.teardown()
                self._tool_status["teardown_ok"] = True
        except Exception as exc:
            log_event("dynamic_analyzer", "teardown_failed", error=repr(exc))
            self._degrade(Degradation.TEARDOWN_INCOMPLETE, repr(exc))

    # ================================================================= frida
    def _on_message(self, message: dict[str, Any], data: bytes | None) -> None:
        """Frida `on_message` callback — the ORIGIN of host-clock stamping.

        Every hook `send()` is stamped with `host_ts = time.time()` (host clock at receipt) so the
        normalizer's timeline is anchored to the host, not the (snapshot-frozen) guest clock.
        """
        if message.get("type") == "send":
            payload = message.get("payload")
            event = dict(payload) if isinstance(payload, dict) else {"summary": str(payload)}
        elif message.get("type") == "error":
            event = {"hook": "frida", "category": "crash", "api": "frida.error",
                     "summary": str(message.get("description", "frida script error"))}
        else:
            return
        event["host_ts"] = time.time()
        self._frida_events.append(event)

    def _load_hooks(self) -> list[tuple[str, str]]:
        """Read each hook `.js` from disk in load order. A missing/unreadable hook is a tool-FAILURE
        degradation (`hook_load_failed:<name>`), never a silent gap."""
        scripts: list[tuple[str, str]] = []
        # anti_evasion is OPT-IN: its always-on File.exists/SystemProperties observers wrap hot startup paths
        # and stall a packed app before it reaches its C2 call (see HOOK_ORDER note). Load it ONLY when a
        # bypass is actually requested for this sample — otherwise the proven net_urls capture is at risk.
        hook_names = list(HOOK_ORDER)
        if self.bypasses:
            hook_names.append(ANTI_EVASION_HOOK)       # evasion bypass (opt-in — interferes with startup)
        for name in hook_names:
            path = HOOK_DIR / f"{name}.js"
            try:
                scripts.append((name, path.read_text(encoding="utf-8")))
                self._tool_status["hooks_loaded"].append(name)
            except OSError as exc:
                log_event("dynamic_analyzer", "hook_load_failed", hook=name, error=repr(exc))
                self._tool_status["hooks_failed"].append(name)
        return scripts

    def _negotiate_hook_config(self) -> None:
        """Post the enabled-bypass set to the just-loaded hooks — the CONTROL channel into the scripts.

        `anti_evasion.js` installs every probe OBSERVER at load (recon reporting is always-on — observing a
        probe never changes what the app sees) but keeps each SPOOF dormant until it receives this
        `hook_config` message, so an unrequested Build.*/prop spoof can't trip a cooperative app into
        dormancy. The engine enables ONLY the bypasses a given sample needs (emulator-props / root /
        debugger / cert-unpinning).

        Best-effort + honest about coverage: the Frida BINDINGS attach path exposes live `script` handles in
        `backend._frida["scripts"]`, so we `post()` the config to each (only anti_evasion registers a
        `hook_config` receiver — the others ignore it). The CLI-fallback path and the code-only build have no
        live handles, so the run proceeds with every spoof OFF (the safe default). Either way the requested
        set is recorded in `run_meta`, so the report always states what we asked for.
        """
        self._run_meta["enabled_bypasses"] = sorted(self.bypasses)
        frida = getattr(self.backend, "_frida", None) or {}
        scripts = frida.get("scripts") or []
        config = {"type": "hook_config", "bypasses": sorted(self.bypasses)}
        posted = 0
        for script in scripts:
            post = getattr(script, "post", None)
            if not callable(post):
                continue
            try:
                post(config)
                posted += 1
            except Exception as exc:  # noqa: BLE001 — a failed post degrades coverage, never wedges the run
                log_event("dynamic_analyzer", "hook_config_post_failed", error=repr(exc))
        if self.bypasses:
            # honesty: every requested bypass is an auditable step recorded in the trace + run_meta
            log_event("dynamic_analyzer", "bypasses_requested",
                      bypasses=sorted(self.bypasses), scripts_posted=posted)

    # ================================================================= helpers
    def _raw(self) -> RawCapture:
        return RawCapture(
            sample_id=self.sample_id,
            package=self.package,
            frida_events=self._frida_events,
            run_meta=self._run_meta,
            tool_status=self._tool_status,
        )

    def _degrade(self, degradation: str, detail: str = "") -> None:
        self._run_meta.setdefault("degradations", [])
        if degradation not in self._run_meta["degradations"]:
            self._run_meta["degradations"].append(degradation)
        if detail:
            log_event("dynamic_analyzer", "degraded", degradation=degradation, detail=detail)

    def _to(self, target: State) -> None:
        """Advance the machine, rejecting any transition that isn't the next legal step."""
        if _TRANSITIONS.get(self.state) is not target:
            raise DynamicEngineError(f"illegal transition {self.state.value} -> {target.value}")
        self.state = target


def _iso(epoch: float) -> str:
    from datetime import datetime
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat().replace("+00:00", "Z")

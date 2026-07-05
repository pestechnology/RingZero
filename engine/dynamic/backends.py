"""Host-agnostic emulator backends for the dynamic engine.

The dynamic engine must run identically on the macOS dev box (arm64 AVD under Hypervisor.framework)
and on the segmented Linux detonation VM (arm64 AVD under KVM). `EmulatorBackend` is the Protocol the
state machine (`analyzer.py`) drives; `NativeHVFBackend` and `LinuxKVMBackend` are the two concrete
implementations. Only the Linux backend ever sees real malware — see CLAUDE.md safety rules.

⚠️ CODE-ONLY IN THIS BUILD. Every method that would touch a live emulator, adb, or Frida is gated by
`require_dynamic_enabled()`, which refuses to run unless `settings.enable_dynamic` is explicitly set.
The default is False, so importing or constructing a backend can never accidentally boot an emulator.
Nothing here is executed by the test suite; the tested unit is `normalizer.py`.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path


# =========================================================== guards =========
class DynamicEngineError(RuntimeError):
    """Base class for dynamic-engine runtime errors."""


class DynamicEngineDisabled(DynamicEngineError):
    """Raised when live-engine code is invoked while the engine is code-only (the default)."""


def require_dynamic_enabled() -> None:
    """Fail-closed gate: the live engine is code-only unless `settings.enable_dynamic` is True.

    This is the single choke point that keeps a live emulator (and, on the Linux backend, real
    malware) from ever starting by accident during development or in CI.
    """
    from app.config import get_settings

    if not get_settings().enable_dynamic:
        raise DynamicEngineDisabled(
            "dynamic engine is CODE-ONLY in this build (settings.enable_dynamic=False). "
            "Live detonation runs only on the segmented, revertible Linux VM with the flag set."
        )


# =========================================================== protocol =======
@runtime_checkable
class EmulatorBackend(Protocol):
    """The contract the state machine drives. Implementations own exactly one emulator instance and
    must be reversible: `revert()` restores the golden snapshot so no run contaminates the next."""

    name: str

    def provision(self, snapshot: str) -> None:
        """Boot read-only from the named golden snapshot (`-no-snapshot-save`), verify the baked-in
        mitm system-CA survives the restore, and re-sync the guest clock (it freezes across restore —
        load-bearing for the host-clock timeline in `normalizer.py`)."""
        ...

    def boot(self) -> None:
        """Wait for `sys.boot_completed`; bind-test ephemeral adb/mitm ports before use."""
        ...

    def install(self, apk_path: str | Path) -> None:
        """`adb install -g` the sample (grant install-time perms; runtime perms via the stimulator)."""
        ...

    def adb_shell(self, *args: str) -> str:
        """Run one `adb shell` command, returning stdout."""
        ...

    def screencap(self) -> bytes:
        """Capture the current screen as PNG bytes (`adb exec-out screencap -p`) — feeds the VLM
        operator edge, which decides the next UI action from the pixels. Never touches the score."""
        ...

    def emu_console(self, *args: str) -> str:
        """Send one emulator-console command (`adb emu …`) — e.g. `sms send`, `geo fix`, `power`. AVD-only:
        a container backend has no console and raises (the stimulator degrades that gracefully)."""
        ...

    def start_capture(self, pcap_path: str | Path, logcat_path: str | Path) -> None:
        """Begin the full-device `raw.pcap` capture and stream `logcat -v time` to disk."""
        ...

    def stop_capture(self) -> None:
        """Flush and CLOSE the capture — `raw.pcap` must always be tshark-readable afterwards."""
        ...

    def attach_frida(self, package: str, scripts: Sequence[tuple[str, str]], on_message) -> None:
        """Spawn+attach Frida using the pid returned by spawn (not package name) so we stay bound
        to the exact process that executes the payload, even after the engine's install/compile churn.
        Load each `(name, js_source)` hook (on the suspended process), then resume. Route `send()` to
        `on_message` (which stamps the HOST clock at receipt — the origin of `behavior.v1`'s `ts`)."""
        ...

    def pull_logcat(self) -> list[str]:
        """Return the captured `logcat -v time` lines (raw text) for the normalizer to merge."""
        ...

    def revert(self) -> None:
        """Restore the golden snapshot / discard all guest state (fully-revertible containment)."""
        ...

    def teardown(self) -> None:
        """Reap the tracked qemu PID by process group; never orphan the emulator on a worker kill."""
        ...


# =========================================================== base ===========
class _BaseBackend:
    """Shared plumbing. Concrete methods are deliberately unimplemented stubs behind the enable gate,
    so the surface is documented and typed without any live-execution code paths in this build."""

    name: str = "base"
    ABI: str = "arm64-v8a"

    def __init__(self, avd_name: str, api_level: int = 30) -> None:
        self.avd_name = avd_name
        self.api_level = api_level
        self._qemu_pid: int | None = None
        self._capturing = False

    # each of these would drive a live emulator → gated + not implemented in the code-only build
    def provision(self, snapshot: str) -> None:
        require_dynamic_enabled()
        raise NotImplementedError(f"{self.name}.provision is code-only in this build")

    def boot(self) -> None:
        require_dynamic_enabled()
        raise NotImplementedError(f"{self.name}.boot is code-only in this build")

    def install(self, apk_path: str | Path) -> None:
        require_dynamic_enabled()
        raise NotImplementedError(f"{self.name}.install is code-only in this build")

    def adb_shell(self, *args: str) -> str:
        require_dynamic_enabled()
        raise NotImplementedError(f"{self.name}.adb_shell is code-only in this build")

    def screencap(self) -> bytes:
        require_dynamic_enabled()
        raise NotImplementedError(f"{self.name}.screencap is code-only in this build")

    def emu_console(self, *args: str) -> str:
        require_dynamic_enabled()
        raise NotImplementedError(f"{self.name}.emu_console: no emulator console on this backend")

    def start_capture(self, pcap_path: str | Path, logcat_path: str | Path) -> None:
        require_dynamic_enabled()
        raise NotImplementedError(f"{self.name}.start_capture is code-only in this build")

    def stop_capture(self) -> None:
        # safe to call even when nothing started — supports the "always closeable pcap" invariant
        self._capturing = False

    def attach_frida(self, package: str, scripts: Sequence[tuple[str, str]], on_message) -> None:
        require_dynamic_enabled()
        raise NotImplementedError(f"{self.name}.attach_frida is code-only in this build")

    def pull_logcat(self) -> list[str]:
        return []

    def revert(self) -> None:
        require_dynamic_enabled()
        raise NotImplementedError(f"{self.name}.revert is code-only in this build")

    def teardown(self) -> None:
        # idempotent best-effort reap; safe to call from a `finally` even if nothing booted
        self._qemu_pid = None
        self._capturing = False


# ========================================================= adb-driven =======
def _subprocess_runner(args: list[str], *, binary: bool = False, check: bool = True, timeout: int = 120):
    """Default command runner: run `args`, return stdout (bytes if `binary` else decoded text). The single
    subprocess chokepoint, isolated so each backend's command construction is unit-tested with a fake."""
    import subprocess

    proc = subprocess.run(args, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise DynamicEngineError(
            f"command failed ({proc.returncode}): {' '.join(args)} :: {proc.stderr[:200]!r}")
    return proc.stdout if binary else proc.stdout.decode("utf-8", "replace")


def _subprocess_spawner(args: list[str], *, stdout_path: str | None = None):
    """Start a long-running process (tcpdump / logcat) in the background; return the handle to reap."""
    import subprocess

    out = open(stdout_path, "wb") if stdout_path else subprocess.DEVNULL
    return subprocess.Popen(args, stdout=out, stderr=subprocess.DEVNULL)


class _AdbBackend(_BaseBackend):
    """Shared adb-driven implementation for every REAL backend. All runtime I/O — adb shell, screencap,
    install, boot-poll, capture, Frida — is IDENTICAL across Waydroid and the AVD backends and lives here
    behind one injectable runner (so command construction is unit-tested without a live device). Only how
    the device is PROVISIONED and REVERTED differs, so subclasses implement just `provision`/`revert`.
    Every device-touching method passes `require_dynamic_enabled()` — code-only until the flag is set."""

    default_serial = "127.0.0.1:5555"
    default_iface = "any"

    def __init__(self, avd_name: str, api_level: int = 30, *, adb_serial: str | None = None,
                 iface: str | None = None, runner=None, spawner=None, spawn_gating: bool = False,
                 use_frida_bindings: bool = False, package: str | None = None) -> None:
        super().__init__(avd_name, api_level)
        self.adb_serial = adb_serial or self.default_serial
        self.iface = iface or self.default_iface
        self._runner = runner or _subprocess_runner
        self._spawner = spawner or _subprocess_spawner
        self._cap_procs: list = []
        # opt-in: also gate+resume brand-new spawns (not just forks) — off by default; child-gating alone
        # already follows the dropped/re-exec'd stage-2 procs we care about (see attach_frida).
        self.spawn_gating = spawn_gating
        # attach_frida DEFAULTS to the proven frida-tools CLI; set True only to exercise the frida-python
        # bindings path (child-gating) — which does NOT yet bring up the ART/Java bridge (see attach_frida).
        self.use_frida_bindings = use_frida_bindings
        # the sample's package, if known up front — lets `install(fresh=True)` uninstall-before-install
        # so a first-run-only C2 registration re-fires (see the install docstring). None => legacy -r.
        self.package = package

    # ---- the single gated subprocess chokepoint (mockable) ------------------
    def _run(self, *args: str, binary: bool = False, check: bool = True, timeout: int = 120):
        require_dynamic_enabled()
        return self._runner(list(args), binary=binary, check=check, timeout=timeout)

    def _adb(self, *args: str, binary: bool = False, check: bool = True, timeout: int = 120):
        return self._run("adb", "-s", self.adb_serial, *args, binary=binary, check=check, timeout=timeout)

    # ---- shared runtime I/O (same for Waydroid + AVD) -----------------------
    def boot(self, tries: int = 60) -> None:
        require_dynamic_enabled()
        import time
        for i in range(tries):
            if (self._adb("shell", "getprop", "sys.boot_completed", check=False, timeout=15) or "").strip() == "1":
                return
            if i + 1 < tries:
                time.sleep(2)
        raise DynamicEngineError(f"{self.name}: sys.boot_completed not reached (device not up?)")

    def install(self, apk_path, *, fresh: bool = True, package: str | None = None) -> None:
        """`adb install -g` the sample (`-g` grants install-time perms up front).

        `fresh=True` (default) does `adb uninstall <pkg>` FIRST when the package is known — the PROVEN
        fix for the "0 events" bug: `install -r` kept the cached first-run state (the ICICI trojan's
        Firebase installation ID) so the app never RE-registered and never phoned home. A clean uninstall
        makes that first-run C2 registration re-fire (see the frida-dynamic-capture memory). The uninstall
        is best-effort (`check=False`) since the app may be absent on a clean guest.

        When no package is known (or `fresh=False`) we keep the legacy `install -g -r` reinstall — the
        behaviour every existing caller relies on (Waydroid reverts via a data snapshot, not per-app)."""
        require_dynamic_enabled()
        pkg = package or self.package
        if fresh and pkg:
            self._adb("uninstall", pkg, check=False, timeout=60)       # wipe cached first-run state
            self._adb("install", "-g", str(apk_path), timeout=180)     # fresh install (NOT -r)
        else:
            self._adb("install", "-g", "-r", str(apk_path), timeout=180)   # legacy reinstall, keeps data

    def adb_shell(self, *args: str) -> str:
        require_dynamic_enabled()
        return self._adb("shell", *args)

    def screencap(self) -> bytes:
        require_dynamic_enabled()
        return self._adb("exec-out", "screencap", "-p", binary=True, timeout=30)

    def start_capture(self, pcap_path, logcat_path) -> None:
        require_dynamic_enabled()
        # host-side tcpdump on the device bridge (no guest root needed) + logcat streamed to disk
        self._cap_procs.append(self._spawner(["tcpdump", "-i", self.iface, "-U", "-w", str(pcap_path)]))
        self._cap_procs.append(self._spawner(
            ["adb", "-s", self.adb_serial, "logcat", "-v", "time"], stdout_path=str(logcat_path)))
        self._capturing = True

    def stop_capture(self) -> None:
        # flush + close so raw.pcap is always tshark-readable afterwards (the capture invariant)
        for p in self._cap_procs:
            try:
                p.terminate()
            except Exception:  # noqa: BLE001 — best-effort reap; never raise out of teardown
                pass
        self._cap_procs = []
        self._capturing = False

    def attach_frida(self, package: str, scripts, on_message) -> None:
        """Spawn+attach Frida through the PYTHON BINDINGS (default), with child-gating so a forked /
        re-exec'd / dropped stage-2 process is followed instead of racing away un-resumed.

        Flow mirrors FKIE Sandroid_core: resolve the device → arm child-gating (resume every gated
        child) → `am force-stop` the package → `spawn([pkg])` the launcher SUSPENDED → `attach(pid)`
        → load every hook onto the still-suspended process → `resume(pid)` so the payload runs already
        instrumented. Binding to the pid `spawn` returns (not the package name) keeps us on the exact
        process that executes the payload even after the engine's install/compile churn. Frida delivers
        each hook `send()` to `on_message(message, data)` on its OWN reactor thread; we just hold the
        device/session/script refs in `self._frida` so nothing is GC'd (a dropped Script auto-unloads).

        The PROVEN frida-tools CLI path is kept as `attach_frida_cli` for fallback."""
        require_dynamic_enabled()

        # DEFAULT to the PROVEN frida-tools CLI. The frida-python bindings below arm native hooks fine but do
        # NOT bring up the ART/Java bridge on a spawned process (dexload/net_urls report "Java unavailable
        # after 30s"), whereas `frida -f` does — verified LIVE (rootsec-c77fc captures via the CLI, never the
        # bindings). Child-gating (dropper stage-2) lives on the bindings path; opt in with `use_frida_bindings`
        # once that Java-bridge gap is closed. Until then, capturing the C2 beats gating we can't yet use.
        if not getattr(self, "use_frida_bindings", False):
            return self.attach_frida_cli(package, scripts, on_message)

        import frida
        from loguru import logger

        # 1) resolve the device: the emulator's own adb serial first, USB/remote provider as the fallback.
        try:
            dev = frida.get_device(self.adb_serial, timeout=10)
        except Exception as exc:  # noqa: BLE001 — serial not registered yet; fall back to the USB provider
            logger.debug(f"frida.get_device({self.adb_serial!r}) failed ({exc!r}); trying get_usb_device")
            dev = frida.get_usb_device(timeout=10)

        # 2) child-gating: frida holds every forked / re-exec'd child SUSPENDED and fires `child_added`;
        #    we resume it so stage-2 code (dropped 2nd APKs, `:remote` services) runs instead of hanging.
        children: list[int] = []

        def _on_child(child) -> None:
            try:
                children.append(child.pid)
                dev.resume(child.pid)                    # follow the fork/re-exec (FKIE default behaviour)
                logger.info(f"frida child-gated pid={child.pid} resumed")
            except Exception as exc:  # noqa: BLE001 — a child we can't resume must never wedge the run
                logger.debug(f"child resume failed pid={getattr(child, 'pid', '?')}: {exc!r}")

        # child_added is a DEVICE signal; child-gating is ENABLED on the SESSION (frida 17.x — the Device has
        # no enable_child_gating). All of this is an enhancement: a gating API that isn't present on this frida
        # build must NEVER abort the core spawn->hook->resume capture, so every gating call is non-fatal.
        try:
            dev.on("child_added", _on_child)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"child_added registration skipped: {exc!r}")
        if self.spawn_gating:
            # opt-in: also catch brand-new spawns (not just children of our pid) and let them run.
            def _on_spawn(spawn) -> None:
                try:
                    children.append(spawn.pid)
                    dev.resume(spawn.pid)
                    logger.info(f"frida spawn-gated pid={spawn.pid} resumed")
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"spawn resume failed pid={getattr(spawn, 'pid', '?')}: {exc!r}")

            try:
                dev.on("spawn_added", _on_spawn)
                dev.enable_spawn_gating()                # Device method (exists on frida 17.x)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"spawn-gating skipped: {exc!r}")

        # 3) force-stop, then spawn SUSPENDED so the hooks are armed before a single line of payload runs.
        self._adb("shell", "am", "force-stop", package, check=False)
        pid = dev.spawn([package])
        session = dev.attach(pid)
        try:
            session.enable_child_gating()                # Session method: now forked/dropped children are held
            logger.debug("frida child-gating enabled on session")
        except Exception as exc:  # noqa: BLE001 — not on every frida build; core capture proceeds regardless
            logger.debug(f"session child-gating skipped: {exc!r}")

        loaded: list = []
        hooks_failed: list = []
        for name, source in scripts:
            try:
                script = session.create_script(source)
                script.on("message", on_message)         # frida calls on_message(message, data) on its thread
                script.load()                            # top-level JS runs here; load onto the SUSPENDED process
                loaded.append(script)
                logger.debug(f"frida hook loaded: {name}")
            except Exception as exc:  # noqa: BLE001 — one bad hook must NOT abort the loop and freeze the app
                hooks_failed.append(name)                # (net_urls is late in HOOK_ORDER — never let an SSL hook
                logger.warning(f"frida hook FAILED, skipping: {name}: {exc!r}")  # throw block the proven capture)

        try:
            dev.resume(pid)                              # ALWAYS resume — a wedged suspended app yields nothing
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"frida resume failed pid={pid}: {exc!r}")
        logger.info(f"frida attached via bindings: pid={pid} hooks={len(loaded)} "
                    f"failed={hooks_failed} package={package}")

        # Hold every ref: the bindings deliver on their own reactor thread, and a GC'd Script unloads.
        self._frida = {"device": dev, "session": session, "pid": pid, "scripts": loaded,
                       "children": children, "hooks_failed": hooks_failed}

    def attach_frida_cli(self, package: str, scripts, on_message) -> None:
        """Documented FALLBACK: drive the PROVEN frida-tools CLI (`frida -f`) instead of the bindings.
        Kept because the CLI session reliably brings up the ART/Java bridge AND delivers every hook event
        (verified: `frida -U -f <pkg> -l net_urls.js ...` streams the firebase/rootsec C2 URLs live). We
        write each hook to a temp file, run the CLI on the package with -l, and stream its stdout
        `message:` lines back into on_message (same dict shape as script.on('message'))."""
        require_dynamic_enabled()
        import ast
        import os
        import shutil
        import subprocess
        import sys
        import tempfile
        import threading

        from loguru import logger

        frida_cli = os.path.join(os.path.dirname(sys.executable), "frida")   # prefer the venv's CLI
        if not os.path.exists(frida_cli):
            frida_cli = shutil.which("frida") or "frida"

        hook_files: list[str] = []
        for name, source in scripts:
            fd, path = tempfile.mkstemp(prefix="hook_", suffix=f"_{name}.js")
            with os.fdopen(fd, "w") as fh:
                fh.write(source)
            hook_files.append(path)

        cmd = [frida_cli, "-U", "-f", package]           # -f spawns + auto-resumes, like the manual run
        for hf in hook_files:
            cmd += ["-l", hf]
        env = {**os.environ, "PYTHONUNBUFFERED": "1"}    # flush each `message:` line immediately
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, bufsize=1, env=env)
        logger.info(f"frida CLI spawned: {' '.join(cmd)}")

        def _pump() -> None:
            # frida-tools prints one line per message: "message: {<dict>} data: <...>". Parse the dict and
            # hand it to on_message unchanged. Blocks reading stdout until the CLI is terminated in teardown.
            assert proc.stdout is not None
            for line in proc.stdout:
                line = line.rstrip("\n")
                if not line.startswith("message:"):
                    continue
                body = line[len("message:"):].strip()
                i = body.rfind(" data:")                 # strip the trailing " data: <...>"
                dict_repr = body[:i].strip() if i != -1 else body
                try:
                    msg = ast.literal_eval(dict_repr)
                except Exception:  # noqa: BLE001 — unparseable line, skip
                    continue
                try:
                    on_message(msg, None)
                except Exception:  # noqa: BLE001 — a bad message must never kill the pump
                    pass

        pump = threading.Thread(target=_pump, daemon=True)
        pump.start()
        self._frida = {"proc": proc, "pump": pump, "hook_files": hook_files}

    # ---- bring-up: subclass-specific ----------------------------------------
    def provision(self, snapshot: str) -> None:
        raise NotImplementedError(f"{self.name}: subclass must implement provision")

    def revert(self) -> None:
        raise NotImplementedError(f"{self.name}: subclass must implement revert")

    def teardown(self) -> None:
        # idempotent best-effort reap; safe from a `finally` even if nothing started.
        self._stop_frida()
        self.stop_capture()
        self._qemu_pid = None

    def _stop_frida(self) -> None:
        """Robust Frida teardown covering BOTH attach paths (bindings default + CLI fallback).

        Bindings: unload every held Script, detach the primary session, and kill any child-gated pids.
        CLI: terminate the frida-tools process and remove the temp hook files. Best-effort throughout —
        teardown runs from a `finally`, so nothing here may raise (the emulator revert is the real reset).
        """
        import os
        f = getattr(self, "_frida", None) or {}

        # ---- bindings path: unload scripts, detach the primary session, reap child-gated pids -------
        for script in f.get("scripts", []):
            try:
                script.unload()
            except Exception:  # noqa: BLE001
                pass
        session = f.get("session")
        if session is not None:
            try:
                session.detach()
            except Exception:  # noqa: BLE001
                pass
        dev = f.get("device")
        if dev is not None:
            for pid in f.get("children", []):
                try:
                    dev.kill(pid)                        # reap the followed stage-2 child session
                except Exception:  # noqa: BLE001
                    pass

        # ---- CLI fallback path: terminate the frida-tools proc, remove the temp hook files ----------
        proc = f.get("proc")
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
        for hf in f.get("hook_files", []):
            try:
                os.remove(hf)
            except Exception:  # noqa: BLE001
                pass

        self._frida = {}                                 # idempotent: a second teardown is a no-op


class _AvdBackend(_AdbBackend):
    """arm64 AVD launched via the SDK `emulator` (HVF on macOS, KVM on Linux) — shared bring-up. The
    emulator writes a clean per-run `raw.pcap` itself via `-tcpdump` at launch, so `start_capture` only
    streams logcat. Subclasses set the safety flag: HVF is benign-dev-only, KVM is the Linux detonator."""

    default_iface = "lo"

    def __init__(self, avd_name: str, api_level: int = 30, *, port: int = 5554,
                 pcap_path: str | None = None, headless: bool = True,
                 frida_server_local: str | None = None, tcpdump_local: str | None = None,
                 contain_guest: bool = False, **kw) -> None:
        super().__init__(avd_name, api_level, adb_serial=f"emulator-{port}", **kw)
        self.port = port
        self.pcap_path = pcap_path
        self.headless = headless
        self.frida_server_local = frida_server_local   # host path to an arch-matched frida-server (or None)
        self.tcpdump_local = tcpdump_local             # host path to an arm64 tcpdump for on-device capture
        self.contain_guest = contain_guest             # cut the guest's egress (real-malware runs)
        self._emu = None

    def provision(self, snapshot: str, *, boot_mode: str | None = None) -> None:
        require_dynamic_enabled()
        args = ["emulator", f"@{self.avd_name}", "-port", str(self.port),
                "-writable-system", "-gpu", "swiftshader_indirect"]
        # boot_mode seeds guest state via the emulator's snapshot flags. The default keeps the current
        # throwaway behaviour (-no-snapshot: neither load nor save), so existing runs are unchanged.
        if boot_mode == "cold":
            args.append("-no-snapshot-load")                 # ignore any saved snapshot, but MAY save on exit
        elif boot_mode == "snapshot":
            args += ["-snapshot", snapshot]                  # boot the named QEMU snapshot (fast golden revert)
        elif boot_mode == "wipe":
            args.append("-wipe-data")                        # factory-reset userdata (fully clean first run)
        else:
            args.append("-no-snapshot")                      # current default: no load, no save (throwaway)
        if self.headless:
            args += ["-no-window", "-no-audio"]
        if self.pcap_path:
            args += ["-tcpdump", str(self.pcap_path)]        # clean per-run PCAP on the virtual NIC
        self._emu = self._spawner(args)                      # long-running: the emulator process
        self._run("adb", "wait-for-device", timeout=300)     # adbd comes up early in the boot

    def create_snapshot(self, name: str) -> str:
        """Save the running guest as a named QEMU snapshot via the emulator console (`adb emu avd snapshot
        save NAME`). Bake a golden 'booted + rooted + frida-server + system-CA' snapshot once, then revert
        to it with `load_snapshot` / `provision(boot_mode='snapshot')` instead of a ~minutes cold boot."""
        require_dynamic_enabled()
        return self._run("adb", "-s", self.adb_serial, "emu", "avd", "snapshot", "save", name,
                         check=False, timeout=180)

    def load_snapshot(self, name: str) -> str:
        """Restore a named QEMU snapshot in-place via the emulator console (`… emu avd snapshot load NAME`)
        — the fast per-run guest reset (no emulator relaunch). On a detonation backend the segmented-VM
        revert is still the outer containment boundary; this is the inner reset."""
        require_dynamic_enabled()
        return self._run("adb", "-s", self.adb_serial, "emu", "avd", "snapshot", "load", name,
                         check=False, timeout=180)

    def boot(self, tries: int = 180) -> None:
        # a fresh COLD AVD boot (headless + swiftshader) is slow — poll generously (up to tries*2s).
        super().boot(tries)                                  # wait for sys.boot_completed
        # post-boot setup, AFTER full boot so it never slows or races the boot itself:
        self._run("adb", "-s", self.adb_serial, "root", check=False, timeout=30)    # google_apis is rootable
        self._run("adb", "-s", self.adb_serial, "wait-for-device", timeout=60)      # adbd restarts after root
        if self.contain_guest:
            self._contain_guest()                            # cut egress before the sample runs
        if self.frida_server_local:
            self._start_frida_server()                       # push + launch frida-server, then attach later

    def _start_frida_server(self) -> None:
        """Push an arch-matched frida-server and launch it — the stand-in for a golden snapshot with Frida
        baked in. Without this, `attach_frida` has nothing to connect to on a fresh AVD.

        IDEMPOTENT + PERSISTENT: if a frida-server is already up (`pidof frida-server`) — persisted across
        a snapshot restore or a prior run on this boot — we SKIP the re-push/relaunch entirely; restarting
        it would tear down every live session. The pushed binary MUST match the venv's frida-python MAJOR
        version (17<->17) or the guest server and host bindings speak different protocols → ProtocolError
        (see requirements.txt); we log the expected version so a mismatch is obvious in the run output."""
        import time

        from loguru import logger

        # already running? (survives snapshot restore / an earlier run on this boot) — never re-push.
        if (self._adb("shell", "pidof", "frida-server", check=False, timeout=15) or "").strip():
            logger.info("frida-server already running — skipping push/launch (idempotent)")
            return

        try:                                                 # version is advisory (for the log); best-effort
            import frida
            expected = frida.__version__
        except Exception:  # noqa: BLE001 — never block the push on a version read
            expected = "?"
        logger.info(f"pushing frida-server; host frida-python={expected} (server MUST match major version)")
        self._run("adb", "-s", self.adb_serial, "push", self.frida_server_local,
                  "/data/local/tmp/frida-server", timeout=120)
        self._run("adb", "-s", self.adb_serial, "shell", "chmod 755 /data/local/tmp/frida-server", check=False)
        self._run("adb", "-s", self.adb_serial, "shell",
                  "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &", check=False)
        time.sleep(2)                                        # let frida-server bind before we attach

    def _contain_guest(self) -> None:
        """Cut the guest's egress (airplane + radios off) so real malware can't phone home. The VLM still
        drives via adb + GPT over the HOST net. NOT a full sinkhole — the sample may stay C2-gated."""
        self._run("adb", "-s", self.adb_serial, "shell",
                  "settings put global airplane_mode_on 1; svc wifi disable; svc data disable", check=False)

    def start_capture(self, pcap_path, logcat_path) -> None:
        require_dynamic_enabled()
        # PCAP is already captured from launch (-tcpdump); here we only stream logcat to disk.
        self._cap_procs.append(self._spawner(
            ["adb", "-s", self.adb_serial, "logcat", "-v", "time"], stdout_path=str(logcat_path)))
        self._capturing = True

    def start_pcap_capture(self, pcap_path, *, guest_path: str = "/data/local/tmp/capture.pcap") -> None:
        """On-device tcpdump capture (FKIE/Dexray pattern) — an ALTERNATIVE to the emulator launch
        `-tcpdump`. Push an arch-matched tcpdump (if `tcpdump_local` is set; else use a guest-provided
        one) and run it in the background on the guest's `any` interface. `-U` writes each packet
        unbuffered so a kill still leaves a valid pcap; `-s 0` keeps the full snaplen. Pair with
        `stop_pcap_capture`, which SIGTERMs it and PULLS the file — the capture invariant (an
        always-closeable pcap) holds either way."""
        require_dynamic_enabled()
        self._guest_pcap = guest_path
        self._host_pcap = str(pcap_path)
        tcpdump_bin = "tcpdump"
        if self.tcpdump_local:
            self._run("adb", "-s", self.adb_serial, "push", self.tcpdump_local,
                      "/data/local/tmp/tcpdump", timeout=120)
            self._run("adb", "-s", self.adb_serial, "shell", "chmod 755 /data/local/tmp/tcpdump", check=False)
            tcpdump_bin = "/data/local/tmp/tcpdump"
        # run on the guest 'any' iface (captures loopback too, which the virtual-NIC -tcpdump misses).
        self._cap_procs.append(self._spawner(
            ["adb", "-s", self.adb_serial, "shell",
             f"{tcpdump_bin} -U -i any -s 0 -w {guest_path}"]))
        self._capturing = True

    def stop_pcap_capture(self) -> None:
        """Stop the on-device tcpdump and PULL its pcap to the host. Best-effort + idempotent: reap the
        host adb-shell handle, SIGTERM the guest tcpdump so it flushes+closes, then pull. Never raises and
        never loses the pcap — if the pull fails the guest file (and any launch `-tcpdump` file) stays."""
        for p in self._cap_procs:
            try:
                p.terminate()
            except Exception:  # noqa: BLE001 — best-effort reap; never raise out of a finally
                pass
        self._cap_procs = []
        guest = getattr(self, "_guest_pcap", None)
        host = getattr(self, "_host_pcap", None)
        try:
            if guest:
                self._adb("shell", "pkill", "-TERM", "tcpdump", check=False, timeout=15)  # flush + close
                if host:
                    self._adb("pull", guest, host, check=False, timeout=180)              # bring it host-side
        except Exception:  # noqa: BLE001 — never lose the pcap or raise out of teardown
            pass
        self._capturing = False

    def emu_console(self, *args: str) -> str:
        # emulator console (`adb -s emulator-N emu …`) — sms send / geo fix / power, for the stimulator.
        require_dynamic_enabled()
        return self._run("adb", "-s", self.adb_serial, "emu", *args, check=False, timeout=30)

    def revert(self) -> None:
        require_dynamic_enabled()
        # `-no-snapshot` discards all guest state on the next provision; tear the emulator down here.
        self.teardown()

    def teardown(self) -> None:
        super().teardown()
        if self._emu is not None:
            try:
                self._emu.terminate()
            except Exception:  # noqa: BLE001 — best-effort reap; never orphan the emulator
                pass
            self._emu = None


class NativeHVFBackend(_AvdBackend):
    """Dev backend: arm64 AVD under Apple Hypervisor.framework on Apple Silicon. Fast iteration for
    building/validating hooks, but it shares a kernel lineage with the dev box and is NOT a containment
    boundary — it must NEVER run real malware (CLAUDE.md). Real samples go to Waydroid / LinuxKVM only."""

    name = "native_hvf"
    SAFE_FOR_REAL_MALWARE = False


class LinuxKVMBackend(_AvdBackend):
    """Detonation backend: arm64 AVD under KVM inside the disposable, L2/L3-segmented, fully-revertible
    Linux VM, only with the pre-detonation egress assertion (see `network.py`) passing fail-closed first."""

    name = "linux_kvm"
    SAFE_FOR_REAL_MALWARE = True


# =========================================================== factory ========
_BACKENDS: dict[str, type[_BaseBackend]] = {
    NativeHVFBackend.name: NativeHVFBackend,
    LinuxKVMBackend.name: LinuxKVMBackend,
}


def make_backend(name: str, avd_name: str, api_level: int = 30, *,
                 package: str | None = None) -> _BaseBackend:
    """Construct a backend by name. Defaults to the dev HVF backend; unknown names raise.

    `package` is threaded into the backend so `install()` can do its PROVEN uninstall-before-install
    (`fresh=True`). Without it the full-engine path leaves `backend.package` unset and `install()`
    falls back to legacy `install -g -r`, which keeps the cached first-run state that caused the
    "0 events" bug (the ICICI trojan never re-registered its Firebase C2). See `_AdbBackend.install`."""
    try:
        cls = _BACKENDS[name]
    except KeyError:
        raise DynamicEngineError(
            f"unknown backend {name!r}; expected one of {sorted(_BACKENDS)}"
        ) from None
    return cls(avd_name=avd_name, api_level=api_level, package=package)

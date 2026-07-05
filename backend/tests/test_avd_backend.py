"""Unit tests for the AVD backends (NativeHVFBackend / LinuxKVMBackend) — arm64 AVD bring-up via the SDK
`emulator`, driven through the injectable runner/spawner. NativeHVF is the Mac dev backend (benign only);
no real emulator/adb/Frida is launched here. Shared adb I/O is inherited from `_AdbBackend`.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from app.config import Settings

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from engine.dynamic.backends import (  # noqa: E402
    DynamicEngineDisabled,
    LinuxKVMBackend,
    NativeHVFBackend,
    make_backend,
)


# ------------------------------------------------------------------- fakes ---
class _Runner:
    def __init__(self, responses=None, log=None):
        self.calls: list[tuple] = []
        self.responses = responses or {}
        self.log = log                         # optional shared timeline (interleaved with frida calls)

    def __call__(self, args, *, binary=False, check=True, timeout=120):
        self.calls.append(tuple(args))
        if self.log is not None:
            self.log.append(("run", tuple(args)))
        key = " ".join(args)
        for needle, value in self.responses.items():
            if needle in key:
                return value
        return b"" if binary else ""

    def cmd(self, needle: str) -> tuple:
        return next(c for c in self.calls if needle in " ".join(c))


class _Proc:
    def __init__(self):
        self.terminated = False
        self.killed = False

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.killed = True


class _Spawner:
    def __init__(self):
        self.calls: list[tuple] = []
        self.procs: list[_Proc] = []

    def __call__(self, args, *, stdout_path=None):
        self.calls.append((tuple(args), stdout_path))
        p = _Proc()
        self.procs.append(p)
        return p


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setattr("app.config.get_settings", lambda: Settings(enable_dynamic=True))


# --------------------------------------------------------------- fake frida --
# A recording stand-in for the `frida` python bindings, installed into sys.modules so the lazy
# `import frida` inside attach_frida picks it up — NO real device/emulator is ever touched. Every
# spawn/attach/resume/load is appended to a SHARED timeline so ordering (force-stop→spawn, load→resume)
# is asserted directly.
class _Kid:                          # a `child_added` / `spawn_added` payload — only `.pid` is read
    def __init__(self, pid):
        self.pid = pid


class _FakeScript:
    def __init__(self, source, log):
        self.source = source
        self._log = log
        self.loaded = False
        self.unloaded = False
        self.handlers: dict = {}

    def on(self, event, cb):
        self.handlers[event] = cb

    def load(self):
        self.loaded = True
        self._log.append(("load", self.source))

    def unload(self):
        self.unloaded = True
        self._log.append(("unload", self.source))


class _FakeSession:
    def __init__(self, pid, log):
        self.pid = pid
        self._log = log
        self.scripts: list[_FakeScript] = []
        self.detached = False
        self.child_gating = False

    def enable_child_gating(self):       # frida 17.x: child-gating is a Session method, NOT a Device method
        self.child_gating = True

    def create_script(self, source):
        s = _FakeScript(source, self._log)
        self.scripts.append(s)
        return s

    def detach(self):
        self.detached = True
        self._log.append(("detach", self.pid))


class _FakeDevice:
    def __init__(self, log, next_pid=4321):
        self._log = log
        self._next_pid = next_pid
        self.events: dict = {}
        self.spawned: list = []
        self.attached: list = []
        self.resumed: list = []
        self.killed: list = []
        self.spawn_gating = False
        self.sessions: list[_FakeSession] = []

    def on(self, event, cb):
        self.events[event] = cb

    def enable_spawn_gating(self):       # frida 17.x Device HAS this; it does NOT have enable_child_gating
        self.spawn_gating = True

    def spawn(self, argv):
        self.spawned.append(list(argv))
        self._log.append(("spawn", tuple(argv)))
        return self._next_pid

    def attach(self, pid):
        self.attached.append(pid)
        self._log.append(("attach", pid))
        sess = _FakeSession(pid, self._log)
        self.sessions.append(sess)
        return sess

    def resume(self, pid):
        self.resumed.append(pid)
        self._log.append(("resume", pid))

    def kill(self, pid):
        self.killed.append(pid)
        self._log.append(("kill", pid))


class _FakeFrida:
    def __init__(self, log, *, get_device_raises=False, next_pid=4321):
        self._get_device_raises = get_device_raises
        self.device = _FakeDevice(log, next_pid=next_pid)
        self.get_device_calls: list = []
        self.get_usb_device_calls: list = []

    def get_device(self, serial, timeout=None):
        self.get_device_calls.append((serial, timeout))
        if self._get_device_raises:
            raise RuntimeError(f"no device {serial!r}")
        return self.device

    def get_usb_device(self, timeout=None):
        self.get_usb_device_calls.append(timeout)
        return self.device


@pytest.fixture
def fake_frida(monkeypatch):
    """Install a recording fake `frida` module; return an installer -> (frida, shared_timeline)."""
    def _install(*, get_device_raises=False, next_pid=4321):
        log: list = []
        fake = _FakeFrida(log, get_device_raises=get_device_raises, next_pid=next_pid)
        monkeypatch.setitem(sys.modules, "frida", fake)
        return fake, log
    return _install


# ------------------------------------------------------------- safety + wiring
def test_hvf_is_benign_only_kvm_is_detonator():
    assert NativeHVFBackend.SAFE_FOR_REAL_MALWARE is False   # never real malware on the Mac
    assert LinuxKVMBackend.SAFE_FOR_REAL_MALWARE is True


def test_serial_derives_from_emulator_port():
    assert NativeHVFBackend("c2dev", port=5554).adb_serial == "emulator-5554"
    assert NativeHVFBackend("c2dev", port=5560).adb_serial == "emulator-5560"


def test_gated_when_dynamic_disabled():
    b = NativeHVFBackend("c2dev", runner=_Runner(), spawner=_Spawner())
    with pytest.raises(DynamicEngineDisabled):
        b.adb_shell("id")
    with pytest.raises(DynamicEngineDisabled):
        b.provision("cold")


# ------------------------------------------------------------ emulator bring-up
def test_provision_launches_emulator_with_tcpdump_and_waits(enabled):
    r, sp = _Runner(), _Spawner()
    NativeHVFBackend("c2dev", pcap_path="/e/raw.pcap", runner=r, spawner=sp).provision("cold")
    emu = next(a for a, _ in sp.calls if a and a[0] == "emulator")
    assert "@c2dev" in emu
    assert "-writable-system" in emu and "-no-window" in emu
    assert "-tcpdump" in emu and "/e/raw.pcap" in emu
    assert r.cmd("wait-for-device")[:2] == ("adb", "wait-for-device")   # root/frida/contain moved to boot()


def test_boot_bootstraps_frida_and_contains_when_asked(enabled, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_: None)      # skip the frida-server settle delay
    r = _Runner({"sys.boot_completed": "1"})               # boot() polls this before the post-boot setup
    NativeHVFBackend("c2dev", runner=r, spawner=_Spawner(),
                     frida_server_local="/tmp/fs", contain_guest=True).boot()
    assert r.cmd("push")[-2:] == ("/tmp/fs", "/data/local/tmp/frida-server")          # frida pushed
    assert any("frida-server" in " ".join(c) and "nohup" in " ".join(c) for c in r.calls)  # + started
    assert any("airplane_mode_on 1" in " ".join(c) for c in r.calls)                 # guest contained
    assert any(c and c[-1] == "root" for c in r.calls)                               # rooted after boot


def test_boot_skips_frida_and_containment_by_default(enabled, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_: None)
    r = _Runner({"sys.boot_completed": "1"})
    NativeHVFBackend("c2dev", runner=r, spawner=_Spawner()).boot()
    assert not any("frida-server" in " ".join(c) for c in r.calls)                   # baked-in assumed
    assert not any("airplane" in " ".join(c) for c in r.calls)                       # benign: no cut


def test_capture_streams_logcat_only(enabled):
    # PCAP comes from launch -tcpdump, so start_capture only spawns logcat (not a second tcpdump).
    sp = _Spawner()
    b = NativeHVFBackend("c2dev", spawner=sp)
    b.start_capture("/e/raw.pcap", "/e/logcat.txt")
    assert len(sp.calls) == 1
    (args, out), = sp.calls
    assert "logcat" in args and out == "/e/logcat.txt"


def test_shared_adb_methods_inherited(enabled):
    r = _Runner({"screencap": b"\x89PNG"})
    b = NativeHVFBackend("c2dev", runner=r)
    assert b.adb_shell("pm", "list") == ""
    assert b.screencap() == b"\x89PNG"
    assert r.cmd("screencap")[:4] == ("adb", "-s", "emulator-5554", "exec-out")


def test_teardown_reaps_the_emulator(enabled):
    sp = _Spawner()
    b = NativeHVFBackend("c2dev", runner=_Runner(), spawner=sp)
    b.provision("cold")
    b.teardown()
    assert b._emu is None
    assert any(p.terminated for p in sp.procs)   # the emulator process was terminated


# ------------------------------------------------------------ snapshots + boot mode
def test_provision_boot_modes_select_emulator_snapshot_flags(enabled):
    def emu_args(boot_mode):
        r, sp = _Runner(), _Spawner()
        NativeHVFBackend("c2dev", runner=r, spawner=sp).provision("golden", boot_mode=boot_mode)
        return next(a for a, _ in sp.calls if a and a[0] == "emulator")

    cold = emu_args("cold")
    assert "-no-snapshot-load" in cold and "-no-snapshot" not in cold   # ignore any saved snapshot; may save

    snap = emu_args("snapshot")
    assert "-snapshot" in snap and snap[snap.index("-snapshot") + 1] == "golden"   # boot the named snapshot

    wipe = emu_args("wipe")
    assert "-wipe-data" in wipe                                         # factory-reset userdata

    default = emu_args(None)
    assert "-no-snapshot" in default                                   # current throwaway default preserved


def test_create_and_load_snapshot_use_emulator_console(enabled):
    r = _Runner()
    b = NativeHVFBackend("c2dev", runner=r)
    b.create_snapshot("golden")
    b.load_snapshot("golden")
    assert r.cmd("snapshot save") == ("adb", "-s", "emulator-5554", "emu", "avd", "snapshot", "save", "golden")
    assert r.cmd("snapshot load") == ("adb", "-s", "emulator-5554", "emu", "avd", "snapshot", "load", "golden")


# ---------------------------------------------------- persistent + pinned frida-server
def test_frida_server_skipped_when_already_running(enabled, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_: None)
    # pidof finds a running frida-server -> boot() must NOT re-push/relaunch it (persistent + idempotent)
    r = _Runner({"sys.boot_completed": "1", "pidof frida-server": "1720"})
    NativeHVFBackend("c2dev", runner=r, spawner=_Spawner(), frida_server_local="/tmp/fs").boot()
    assert any("pidof frida-server" in " ".join(c) for c in r.calls)   # it checked first...
    assert not any("push" in " ".join(c) for c in r.calls)             # ...and skipped the re-push
    assert not any("nohup" in " ".join(c) for c in r.calls)            # ...and skipped the relaunch


# --------------------------------------------------------- clean install flow (fresh)
def test_install_fresh_uninstalls_before_install_with_package(enabled):
    r = _Runner()
    NativeHVFBackend("c2dev", runner=r, package="com.evil.app").install("/tmp/x.apk")
    # fresh (default) + known package: uninstall FIRST, then a clean install -g (NOT -r)
    assert r.cmd("uninstall") == ("adb", "-s", "emulator-5554", "uninstall", "com.evil.app")
    assert r.cmd("install -g") == ("adb", "-s", "emulator-5554", "install", "-g", "/tmp/x.apk")
    assert "-r" not in r.cmd("install -g")                             # proven fix: no stale first-run state
    order = [c[3] for c in r.calls]                                    # the adb subcommand of each call
    assert order.index("uninstall") < order.index("install")          # re-registration re-fires on re-install


def test_install_package_arg_overrides_constructor(enabled):
    r = _Runner()
    NativeHVFBackend("c2dev", runner=r).install("/tmp/x.apk", package="com.other.pkg")
    assert r.cmd("uninstall") == ("adb", "-s", "emulator-5554", "uninstall", "com.other.pkg")


def test_install_without_package_keeps_legacy_reinstall(enabled):
    # no package known anywhere -> can't uninstall cleanly -> legacy `install -g -r` (unchanged behaviour)
    r = _Runner()
    NativeHVFBackend("c2dev", runner=r).install("/tmp/x.apk")
    assert not any("uninstall" in " ".join(c) for c in r.calls)
    assert r.cmd("install") == ("adb", "-s", "emulator-5554", "install", "-g", "-r", "/tmp/x.apk")


def test_install_fresh_false_forces_legacy_reinstall_even_with_package(enabled):
    r = _Runner()
    NativeHVFBackend("c2dev", runner=r, package="com.evil.app").install("/tmp/x.apk", fresh=False)
    assert not any("uninstall" in " ".join(c) for c in r.calls)
    assert r.cmd("install") == ("adb", "-s", "emulator-5554", "install", "-g", "-r", "/tmp/x.apk")


# ------------------------------------------------------ on-device tcpdump capture
def test_start_pcap_capture_pushes_tcpdump_and_runs_on_device(enabled):
    r, sp = _Runner(), _Spawner()
    b = NativeHVFBackend("c2dev", runner=r, spawner=sp, tcpdump_local="/host/tcpdump")
    b.start_pcap_capture("/e/raw.pcap")
    # arch-matched tcpdump pushed + made executable
    assert r.cmd("push") == ("adb", "-s", "emulator-5554", "push", "/host/tcpdump", "/data/local/tmp/tcpdump")
    assert any("chmod 755 /data/local/tmp/tcpdump" in " ".join(c) for c in r.calls)
    # on-device tcpdump spawned exactly per the FKIE pattern: -U -i any -s 0 -w <guest pcap>
    (args, _), = sp.calls
    assert args[:4] == ("adb", "-s", "emulator-5554", "shell")
    assert " ".join(args).endswith("/data/local/tmp/tcpdump -U -i any -s 0 -w /data/local/tmp/capture.pcap")


def test_start_pcap_capture_without_local_binary_uses_guest_tcpdump(enabled):
    r, sp = _Runner(), _Spawner()
    NativeHVFBackend("c2dev", runner=r, spawner=sp).start_pcap_capture("/e/raw.pcap")
    assert not any("push" in " ".join(c) for c in r.calls)             # no binary to push
    (args, _), = sp.calls
    assert args[4].startswith("tcpdump ")                              # guest-provided tcpdump on PATH
    assert " ".join(args).endswith("tcpdump -U -i any -s 0 -w /data/local/tmp/capture.pcap")


def test_stop_pcap_capture_pkills_guest_tcpdump_and_pulls(enabled):
    r, sp = _Runner(), _Spawner()
    b = NativeHVFBackend("c2dev", runner=r, spawner=sp, tcpdump_local="/host/tcpdump")
    b.start_pcap_capture("/e/raw.pcap")
    b.stop_pcap_capture()
    assert any("pkill -TERM tcpdump" in " ".join(c) for c in r.calls)  # SIGTERM -> flush + close a valid pcap
    assert r.cmd("pull") == ("adb", "-s", "emulator-5554", "pull",
                             "/data/local/tmp/capture.pcap", "/e/raw.pcap")   # then pull it host-side
    assert all(p.terminated for p in sp.procs)                         # host adb-shell handle reaped


# ------------------------------------------------------- frida bindings attach
def test_attach_frida_bindings_spawns_gates_and_resumes_after_load(enabled, fake_frida):
    fake, log = fake_frida(next_pid=4321)
    r = _Runner(log=log)
    b = NativeHVFBackend("c2dev", runner=r, spawner=_Spawner())
    b.use_frida_bindings = True                          # exercise the bindings path (default delegates to CLI)
    received: list = []
    b.attach_frida("com.evil.app", [("net_urls", "SRC_A"), ("ssl_write", "SRC_B")],
                   lambda m, d: received.append((m, d)))
    dev = fake.device

    # resolved by the emulator's adb serial (timeout=10), not the USB fallback
    assert fake.get_device_calls == [("emulator-5554", 10)]
    assert fake.get_usb_device_calls == []

    # child-gating armed on the SESSION (frida 17.x) with a device handler that resumes gated children
    assert b._frida["session"].child_gating is True
    assert "child_added" in dev.events

    # force-stop happened BEFORE the spawn (both live on the shared timeline)
    fs_idx = next(i for i, (k, v) in enumerate(log) if k == "run" and "force-stop" in " ".join(v))
    spawn_idx = next(i for i, (k, _) in enumerate(log) if k == "spawn")
    assert fs_idx < spawn_idx
    assert dev.spawned == [["com.evil.app"]]

    # attach bound to the pid spawn returned (not the package name)
    assert dev.attached == [4321]
    assert b._frida["pid"] == 4321                        # analyzer reads this into frida_attached_pid

    # every hook loaded, and the process resumed only AFTER the last load
    assert len(b._frida["scripts"]) == 2
    assert all(s.loaded for s in b._frida["scripts"])
    load_idxs = [i for i, (k, _) in enumerate(log) if k == "load"]
    resume_idx = next(i for i, (k, v) in enumerate(log) if k == "resume" and v == 4321)
    assert load_idxs and max(load_idxs) < resume_idx

    # the exported self._frida shape other phases rely on
    assert set(b._frida) == {"device", "session", "pid", "scripts", "children", "hooks_failed"}
    assert b._frida["device"] is dev

    # each script routes messages straight to the analyzer callback as (message, data)
    handler = b._frida["scripts"][0].handlers["message"]
    handler({"type": "send", "payload": {"hook": "net_urls"}}, None)
    assert received == [({"type": "send", "payload": {"hook": "net_urls"}}, None)]


def test_attach_frida_child_added_handler_resumes_children(enabled, fake_frida):
    fake, log = fake_frida()
    b = NativeHVFBackend("c2dev", runner=_Runner(log=log), spawner=_Spawner(), use_frida_bindings=True)
    b.attach_frida("com.evil.app", [("net_urls", "SRC")], lambda m, d: None)
    dev = fake.device

    dev.events["child_added"](_Kid(9999))                # a forked/re-exec'd stage-2 child appears
    assert 9999 in dev.resumed                           # ...and gets resumed instead of hanging
    assert 9999 in b._frida["children"]


def test_attach_frida_falls_back_to_usb_device(enabled, fake_frida):
    fake, log = fake_frida(get_device_raises=True)       # serial not registered yet
    b = NativeHVFBackend("c2dev", runner=_Runner(log=log), spawner=_Spawner(), use_frida_bindings=True)
    b.attach_frida("com.evil.app", [], lambda m, d: None)
    assert fake.get_device_calls == [("emulator-5554", 10)]
    assert fake.get_usb_device_calls == [10]             # fell through to the USB/remote provider
    assert b._frida["device"] is fake.device


def test_attach_frida_spawn_gating_is_opt_in(enabled, fake_frida):
    fake, log = fake_frida()
    # default: no spawn-gating (child-gating alone follows our forks)
    NativeHVFBackend("c2dev", runner=_Runner(log=log), spawner=_Spawner(),
                     use_frida_bindings=True).attach_frida(
        "com.evil.app", [("net_urls", "SRC")], lambda m, d: None)
    assert fake.device.spawn_gating is False
    assert "spawn_added" not in fake.device.events

    # opt-in: spawn-gating armed + its handler resumes brand-new spawns
    fake2, log2 = fake_frida()
    b = NativeHVFBackend("c2dev", runner=_Runner(log=log2), spawner=_Spawner(),
                         spawn_gating=True, use_frida_bindings=True)
    b.attach_frida("com.evil.app", [("net_urls", "SRC")], lambda m, d: None)
    assert fake2.device.spawn_gating is True
    fake2.device.events["spawn_added"](_Kid(7777))
    assert 7777 in fake2.device.resumed
    assert 7777 in b._frida["children"]


def test_teardown_stops_bindings_frida(enabled, fake_frida):
    fake, log = fake_frida()
    b = NativeHVFBackend("c2dev", runner=_Runner(log=log), spawner=_Spawner(), use_frida_bindings=True)
    b.attach_frida("com.evil.app", [("net_urls", "A"), ("ssl_write", "B")], lambda m, d: None)
    fake.device.events["child_added"](_Kid(9999))        # a followed child to reap
    b.teardown()

    sess = fake.device.sessions[0]
    assert all(s.unloaded for s in sess.scripts)         # every held Script unloaded
    assert sess.detached is True                         # primary session detached
    assert 9999 in fake.device.killed                    # child-gated pid reaped
    assert b._frida == {}                                # idempotent: a second teardown is a no-op


def test_teardown_stops_cli_fallback_shape(tmp_path):
    # the CLI-fallback `_frida` shape ({proc, hook_files}) is still cleaned up by the unified teardown
    b = NativeHVFBackend("c2dev", runner=_Runner(), spawner=_Spawner())
    hook = tmp_path / "hook_net_urls.js"
    hook.write_text("// hook")
    proc = _Proc()
    b._frida = {"proc": proc, "pump": None, "hook_files": [str(hook)]}
    b.teardown()
    assert proc.terminated is True
    assert not hook.exists()                             # temp hook file removed
    assert b._frida == {}


def test_attach_frida_cli_fallback_method_exists():
    # the proven CLI path stays available (documented fallback) alongside the bindings default
    assert callable(NativeHVFBackend.attach_frida_cli)
    assert NativeHVFBackend.attach_frida is not NativeHVFBackend.attach_frida_cli


# ------------------------------------------------------------------- factory -
def test_factory_registers_avd_backends():
    assert isinstance(make_backend("native_hvf", avd_name="c2dev"), NativeHVFBackend)
    assert isinstance(make_backend("linux_kvm", avd_name="c2dev"), LinuxKVMBackend)


def test_factory_threads_package_for_fresh_install():
    # make_backend must thread `package` into the backend so the full-engine path arms the PROVEN
    # uninstall-before-install (fresh=True). Without it install() falls back to legacy `-r` and keeps the
    # cached first-run state (the "0 events" bug) — the analyzer relies on this being wired end-to-end.
    assert make_backend("native_hvf", avd_name="c2dev", package="com.evil.app").package == "com.evil.app"
    assert make_backend("linux_kvm", avd_name="c2dev", package="com.evil.app").package == "com.evil.app"
    assert make_backend("native_hvf", avd_name="c2dev").package is None   # default unchanged (legacy -r)

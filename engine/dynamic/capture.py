"""Reusable PROVEN dynamic capture — factored out of `run_frida_capture.py` VERBATIM.

`capture_behavior()` runs the exact reliable manual flow: boot the AVD, root + start frida-server
(+ airplane when contained), do the uninstall-before-install so a first-run C2 registration re-fires,
spawn the app under the frida-tools CLI with the OBSERVING `DEFAULT_HOOKS`, stream its `message:` lines
into events for a dwell window, then `normalize()` into a schema-valid `behavior.v1` `BehaviorReport`.

This is the path the orchestrator triggers for a LIVE detonation — the full-engine
`DynamicAnalyzer.stimulate` path is flaky and must NOT be used for capture. Every device-touching call
is gated fail-closed behind `require_dynamic_enabled()` (via the backend), so *importing* this module
never boots an emulator; the heavy imports (backend, normalizer, frida CLI) live INSIDE the function.
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.schemas import BehaviorReport

_ROOT = Path(__file__).resolve().parents[2]           # engine/dynamic -> engine -> repo root
HOOKS = _ROOT / "engine" / "dynamic" / "hooks"
# Observing hooks only (NO anti_evasion — its Build.* tampering trips packed samples into dormancy).
# dexload catches the packer decrypting + loading its stage-2 dex (T1407) — essential for droppers.
DEFAULT_HOOKS = ["net_urls.js", "content_provider.js", "ssl_write.js", "telephony.js", "dexload.js"]


def capture_behavior(
    apk_path: str,
    package: str,
    *,
    avd: str = "c2dev",
    frida_server: str = "/tmp/fs",
    window: int = 45,
    contain: bool = True,
    headless: bool = True,
    out_dir: str | None = None,
) -> BehaviorReport:
    """Run the proven `frida -f` capture and return a schema-valid `behavior.v1` `BehaviorReport`.

    Boots `avd`, roots + starts frida-server (`frida_server` binary), cuts guest egress when `contain`
    (airplane — net_urls still captures the C2 URL pre-encryption, so nothing leaves the guest), does the
    uninstall-before-install (`fresh=True`) so the first-run C2 registration re-fires, then spawns the app
    under the frida-tools CLI with `DEFAULT_HOOKS`, pumps `message:` lines into events for `window`
    seconds, and normalizes. When `out_dir` is given it also writes `behavior.json` + `logcat.txt` there.
    The emulator is ALWAYS torn down (never orphaned). Gated: the backend's `require_dynamic_enabled()`
    refuses to run unless `settings.enable_dynamic` is set (fail-closed, code-only by default).
    """
    from loguru import logger

    from engine.dynamic.backends import NativeHVFBackend
    from engine.dynamic.normalizer import RawCapture, normalize

    logger.disable("androguard")

    # Per-run WIRE capture: the emulator writes a clean raw.pcap on the virtual NIC via -tcpdump. This is
    # the ONLY thing that recovers a DIRECT-IP C2 (no URL, no DNS) the frida Java hooks can't see — e.g. a
    # packed dropper beaconing to a hardcoded IP. It carries the C2 only when the guest has egress
    # (contain=False / DEV_OBSERVE); airplane yields an ~empty pcap, but net_urls still recovers URL-based
    # C2 (the Firebase project) pre-encryption, so both C2 shapes are covered across the two policies.
    out = Path(out_dir) if out_dir else Path(tempfile.mkdtemp(prefix="capture_"))
    out.mkdir(parents=True, exist_ok=True)
    pcap_path = out / "raw.pcap"
    b = NativeHVFBackend(avd, headless=headless, frida_server_local=frida_server,
                         contain_guest=contain, pcap_path=str(pcap_path))
    print(f"boot + frida-server + tcpdump + {'airplane' if contain else 'ONLINE'} ...")
    b.provision("cold")
    b.boot()                                              # root + frida-server (+ airplane if contain)
    b._adb("shell", "setenforce", "0", check=False)
    if not contain:                                       # DEV_OBSERVE: c2dev PERSISTS airplane_mode; forcing
        for cmd in (["su", "0", "settings", "put", "global", "airplane_mode_on", "0"],  # the guest ONLINE
                    # the setting alone doesn't toggle the radio — broadcast AIRPLANE_MODE to apply it:
                    ["su", "0", "am", "broadcast", "-a", "android.intent.action.AIRPLANE_MODE", "--ez", "state", "false"],
                    ["su", "0", "svc", "wifi", "enable"], ["su", "0", "svc", "data", "enable"]):
            b._adb("shell", *cmd, check=False)
        time.sleep(8)                                     # let the radio re-validate before the app runs
        conn = str(b._adb("shell", "dumpsys", "connectivity", check=False) or "")
        print(f"guest egress: {'ONLINE' if 'VALIDATED' in conn else 'OFFLINE?'} "
              f"({conn.count('VALIDATED')} validated networks)")
    print("uninstall (fresh Firebase registration) + install -g ...")
    # fresh=True uninstalls first so the cached Firebase FID is wiped and the app RE-registers (the proven
    # fix); with a package known it emits `adb uninstall` then `adb install -g` (NOT -r), perms up front.
    b.install(apk_path, fresh=True, package=package)

    frida_cli = os.path.join(os.path.dirname(sys.executable), "frida")
    cmd = [frida_cli, "-U", "-f", package]
    for h in DEFAULT_HOOKS:
        cmd += ["-l", str(HOOKS / h)]
    print("CAPTURE:", " ".join(cmd))

    events: list[dict] = []
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, bufsize=1, env=env)

    def _pump() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip("\n")
            if line.startswith(("Spawned", "Resuming")):
                print("CLI>", line[:80])
                continue
            if not line.startswith("message:"):
                continue
            body = line[len("message:"):].strip()
            i = body.rfind(" data:")
            dict_repr = body[:i].strip() if i != -1 else body
            try:
                msg = ast.literal_eval(dict_repr)
            except Exception:  # noqa: BLE001
                continue
            if msg.get("type") == "send" and isinstance(msg.get("payload"), dict):
                p = dict(msg["payload"])
                p["host_ts"] = time.time()
                events.append(p)
                print("EVENT>", f"[{p.get('hook')}]", (p.get("summary") or "")[:88])

    spawn_epoch = time.time()
    threading.Thread(target=_pump, daemon=True).start()

    # STIMULATE: `frida -f` only LAUNCHES the app; a packed dropper needs a nudge to run its logic and
    # beacon. During the dwell, fire BOOT_COMPLETED (wakes boot/install receivers that phone home) and tap
    # through consent dialogs, so the direct-IP C2 actually connects and lands in the pcap.
    def _stimulate() -> None:
        time.sleep(8)                                     # let the app settle past its splash/anti-tamper
        b._adb("shell", "am", "broadcast", "-a", "android.intent.action.BOOT_COMPLETED",
               "-p", package, check=False)
        for _ in range(8):
            b._adb("shell", "input", "tap", "540", "1400", check=False)
            time.sleep(1.2)
            b._adb("shell", "input", "tap", "540", "1600", check=False)
            time.sleep(1.2)

    threading.Thread(target=_stimulate, daemon=True).start()
    time.sleep(window)
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:  # noqa: BLE001
        proc.kill()

    raw = RawCapture(
        sample_id=f"sha256:{Path(apk_path).stem}", package=package, frida_events=events,
        run_meta={"backend": "native_hvf", "api_level": 33, "abi": "arm64-v8a",
                  "egress_policy": "OFFLINE_SINKHOLE" if contain else "DEV_OBSERVE",
                  "analysis_window_sec": window,
                  "started_at": spawn_epoch, "app_resume_epoch": spawn_epoch},
    )
    report = normalize(raw)
    report.artifacts.pcap = str(pcap_path)                # feed the wire capture into correlation/scoring
    if out_dir is not None:
        (out / "behavior.json").write_text(report.model_dump_json(indent=2))
        print(f"\n=== {len(events)} frida events -> {out / 'behavior.json'} ({len(report.events)} normalized) ===")
    print("ROOTSEC-C77FC CAPTURED:", any("rootsec-c77fc" in str(e) for e in events))
    try:                                                 # dump logcat BEFORE teardown for diagnosis
        lc = subprocess.run(["adb", "-s", b.adb_serial, "logcat", "-d", "-v", "time"],
                            capture_output=True, text=True, timeout=25)
        if out_dir is not None:
            (out / "logcat.txt").write_text(lc.stdout)
        fb = [ln for ln in lc.stdout.splitlines() if "irebase" in ln or "zbiltp" in ln]
        print(f"logcat -> {out / 'logcat.txt' if out_dir is not None else '(not saved)'} ({len(fb)} app/firebase lines)")
    except Exception as exc:  # noqa: BLE001
        print("logcat dump:", exc)
    try:
        b.teardown()
    except Exception as exc:  # noqa: BLE001
        print("teardown:", exc)
    return report

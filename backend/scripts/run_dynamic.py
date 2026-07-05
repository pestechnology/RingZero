#!/usr/bin/env python3
"""Drive ONE live dynamic run against the local AVD and write behavior.v1 — the code-driven detonation.

    ENABLE_DYNAMIC=true python backend/scripts/run_dynamic.py <apk> [--package PKG] [--malware] [--headless]

Prereqs: an AVD (default `c2dev`) exists; `adb`/`emulator` on PATH; a frida-server binary at --frida
(default /tmp/fs). Kill any running emulator first (`adb emu kill`). `--malware` cuts the guest network
(airplane) BEFORE the app runs — the pragmatic AVD containment; NOT a full sinkhole (the sample may stay
C2-gated). The emulator window is shown unless --headless.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]          # scripts -> backend -> repo root
sys.path.insert(0, str(_ROOT))                       # engine/ lives at the repo root
sys.path.insert(0, str(_ROOT / "backend"))           # app/ lives under backend/


def main() -> None:
    ap = argparse.ArgumentParser(description="live dynamic detonation -> behavior.v1")
    ap.add_argument("apk")
    ap.add_argument("--package", default="", help="app package (auto-detected from the APK if omitted)")
    ap.add_argument("--avd", default="c2dev")
    ap.add_argument("--frida", default="/tmp/fs", help="host path to an arch-matched frida-server binary")
    ap.add_argument("--malware", action="store_true", help="cut guest egress before the app runs")
    ap.add_argument("--headless", action="store_true", help="hide the emulator window (default: show it)")
    ap.add_argument("--window", type=int, default=90, help="analysis dwell seconds — how long the app runs")
    ap.add_argument("--out", default="/tmp/run")
    args = ap.parse_args()

    os.environ.setdefault("ENABLE_DYNAMIC", "true")      # flip the fail-closed gate for this run

    from loguru import logger
    logger.disable("androguard")                         # its DEBUG log floods the run output

    package = args.package
    if not package:
        from androguard.core.apk import APK
        package = APK(args.apk).get_package()
        print(f"auto-detected package: {package}")

    from engine.dynamic.analyzer import DynamicAnalyzer
    from engine.dynamic.backends import NativeHVFBackend
    from engine.dynamic.network import EgressPolicy

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    backend = NativeHVFBackend(
        args.avd, port=5554, headless=args.headless,
        pcap_path=str(out / "raw.pcap"),
        frida_server_local=args.frida,
        contain_guest=args.malware,
        package=package,        # so the analyzer's install() uninstalls-first -> first-run C2 re-registers
    )
    report = DynamicAnalyzer(
        sample_id=f"sha256:{Path(args.apk).stem}",
        package=package,
        backend=backend,
        work_dir=str(out),
        window_sec=args.window,                          # dwell so a packed app has time to detonate
        egress_policy=EgressPolicy.DEV_OBSERVE,          # backend --malware airplane is the containment
    ).run(args.apk)

    (out / "behavior.json").write_text(report.model_dump_json(indent=2))
    print(f"\n=== behavior.v1 -> {out / 'behavior.json'} ===")
    print(f"package: {report.package} | events: {len(report.events)} | degradations: {report.run.degradations}")
    for e in report.events[:25]:
        print(f"  [{e.seq:>3}] {e.category.value:<12} {(e.api or ''):<28} {(e.summary or '')[:70]}")


if __name__ == "__main__":
    main()

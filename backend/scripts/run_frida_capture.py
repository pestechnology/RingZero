#!/usr/bin/env python3
"""Automate the EXACT proven manual capture and write a schema-valid behavior.v1.

This is the reliable path: it does what the user's working `frida -f` run does, nothing more —
boot + root + frida-server + `install -g` (perms up front) + airplane (contained) + spawn under the
frida-tools CLI with the OBSERVING hooks only (net_urls / content_provider / ssl_write — NO anti_evasion
tampering, NO stimulation churn). It streams the CLI's `message:` lines into events and normalizes them.

    ENABLE_DYNAMIC=true python backend/scripts/run_frida_capture.py [apk] [--online] [--window N]

Airplane is ON by default (net_urls captures the C2 URL pre-encryption, so nothing leaves the guest).

The capture body now lives in `engine.dynamic.capture.capture_behavior` (so the orchestrator can trigger
the SAME proven path for a live detonation); this script is its CLI wrapper — behaviour is unchanged.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT))
sys.path.insert(0, str(_ROOT / "backend"))
os.environ.setdefault("ENABLE_DYNAMIC", "true")

from engine.dynamic.capture import capture_behavior  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="proven manual frida capture -> behavior.v1")
    ap.add_argument("apk", nargs="?", default=os.path.expanduser("~/Downloads/icici.apk"))
    ap.add_argument("--package", default="com.ozxwbg.zbiltp")
    ap.add_argument("--avd", default="c2dev")
    ap.add_argument("--frida", default="/tmp/fs")
    ap.add_argument("--window", type=int, default=40, help="seconds to capture under Frida")
    ap.add_argument("--online", action="store_true", help="do NOT cut the guest network (default: airplane)")
    ap.add_argument("--headless", action="store_true", help="hide the emulator window (default: windowed, like the manual)")
    ap.add_argument("--out", default="/tmp/run")
    args = ap.parse_args()

    capture_behavior(
        args.apk,
        args.package,
        avd=args.avd,
        frida_server=args.frida,
        window=args.window,
        contain=not args.online,
        headless=args.headless,
        out_dir=args.out,
    )


if __name__ == "__main__":
    main()

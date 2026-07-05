"""Deterministic stimulation — drive the installed app so gated payloads fire.

Loan-fraud / SMS-stealer malware hides its payload behind permission grants, a first-run UI, and
telephony/SMS events. The Stimulator applies a *scripted, deterministic* sequence — `pm grant`, a
uiautomator2 UI walk + a monkey tail, emulator console triggers (`sms send`, `geo fix`, `power`), and
broadcasts — and returns each step timestamped so `coverage` stays auditable ("what did we tap?").

The VLM robot-user (an AI edge layer, see docs/ai-usage.md) can drive *coverage* past a login/OTP/KYC
gate a script can't, but it lives OUTSIDE this deterministic core and never observes maliciousness —
so it can raise coverage without ever touching the score. This module is the deterministic fallback.

Only the seeded FAKE PII is ever entered. ⚠️ CODE-ONLY IN THIS BUILD: every device-touching method is
gated by `require_dynamic_enabled()`; `plan()` (pure data) is the only inert, side-effect-free part.
"""
from __future__ import annotations

import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from engine.dynamic.backends import require_dynamic_enabled

if TYPE_CHECKING:
    from engine.dynamic.backends import EmulatorBackend

# Seeded FAKE PII only — never real data (CLAUDE.md safety). Used to fill first-run forms.
SEEDED_FAKE_PII: dict[str, str] = {
    "name": "Test Investigator",
    "phone": "+919000000000",
    "pan": "ABCDE1234F",
    "otp": "000000",
    "address": "1 Test Road, Bengaluru",
}
# Runtime-dangerous permissions worth granting up front so a payload isn't blocked on a prompt.
GRANTABLE_PERMISSIONS = (
    "android.permission.READ_CONTACTS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_CALL_LOG",
)

# UI-walk vocabulary: forward-progress buttons to tap, and field hints -> which seeded fake value to type.
_FORWARD_WORDS = ("allow", "continue", "next", "ok", "okay", "login", "log in", "sign in", "submit",
                  "grant", "agree", "accept", "start", "get started", "proceed", "yes", "confirm", "done")
_FIELD_HINTS = (("phone", "phone"), ("mobile", "phone"), ("otp", "otp"), ("pin", "pin"), ("pan", "pan"),
                ("email", "email"), ("amount", "amount"), ("address", "address"), ("name", "name"))


def _bounds_center(bounds: str) -> tuple[int, int] | None:
    """'[x1,y1][x2,y2]' -> the tap point at the box centre, or None if unparseable."""
    pts = re.findall(r"\[(\d+),(\d+)\]", bounds or "")
    if len(pts) != 2:
        return None
    (x1, y1), (x2, y2) = pts
    return (int(x1) + int(x2)) // 2, (int(y1) + int(y2)) // 2


def _parse_ui_nodes(xml: str) -> list[dict[str, Any]]:
    """Parse an `uiautomator dump` into tappable nodes (best-effort; a malformed dump -> [])."""
    try:
        root = ET.fromstring(xml)
    except (ET.ParseError, TypeError):
        return []
    nodes: list[dict[str, Any]] = []
    for n in root.iter("node"):
        centre = _bounds_center(n.attrib.get("bounds", ""))
        if centre is None:
            continue
        nodes.append({
            "text": (n.attrib.get("text") or "").strip(),
            "rid": n.attrib.get("resource-id") or "",
            "cls": n.attrib.get("class") or "",
            "clickable": n.attrib.get("clickable") == "true",
            "centre": centre,
        })
    return nodes


@dataclass
class StimStep:
    """One auditable stimulation action, host-clock stamped (feeds `behavior.v1` stimulus events)."""

    kind: str                      # grant | ui | monkey | sms | geo | power | broadcast
    detail: str
    host_ts: float
    ok: bool = True

    def as_event(self) -> dict[str, Any]:
        """Render as a raw normalizer event (source/category = stimulus) so the timeline shows it."""
        return {
            "hook": "stimulus",
            "source": "stimulus",
            "category": "stimulus",
            "api": self.kind,
            "summary": self.detail,
            "host_ts": self.host_ts,
            "args": {"ok": self.ok},
        }


@dataclass
class Stimulator:
    """Scripted deterministic stimulation over an `EmulatorBackend`."""

    package: str
    window_sec: int = 120          # 120s for the deterministic demo; 5–10 min for real samples
    steps: list[StimStep] = field(default_factory=list)

    # ------------------------------------------------------------------ plan
    def plan(self) -> list[dict[str, str]]:
        """Pure, side-effect-free description of what `run()` WOULD do — safe to call anytime (used in
        the report's 'what did we exercise' section, and unit-inspectable without an emulator)."""
        plan: list[dict[str, str]] = [{"kind": "grant", "detail": p} for p in GRANTABLE_PERMISSIONS]
        plan += [
            {"kind": "ui", "detail": "uiautomator2 walk: dismiss splash, fill first-run form (seeded fake PII)"},
            {"kind": "monkey", "detail": "bounded monkey tail for residual coverage"},
            {"kind": "sms", "detail": "console: sms send +919111111111 'OTP 000000'"},
            {"kind": "geo", "detail": "console: geo fix 77.59 12.97 (Bengaluru)"},
            {"kind": "power", "detail": "console: power triggers (charge/idle) to unblock lifecycle gates"},
            {"kind": "broadcast", "detail": "BOOT_COMPLETED / SMS_RECEIVED broadcasts"},
        ]
        return plan

    # ------------------------------------------------------------------ run
    def run(self, backend: EmulatorBackend) -> list[StimStep]:
        """Execute the plan against a live backend, one group at a time. Each group is ISOLATED so a
        single flaky one (a weird screen, a missing console) records an auditable failed step and the
        rest still run — stimulation must maximise coverage, not abort on the first hiccup."""
        require_dynamic_enabled()
        for group in (self.grant_permissions, self.ui_walk, self.trigger_telephony, self.monkey_tail):
            try:
                group(backend)
            except Exception as exc:  # noqa: BLE001 — isolate groups; never abort the whole run
                self._record(group.__name__, f"group failed: {exc.__class__.__name__}", ok=False)
        return self.steps

    # ---------------------------------------------------------- action groups
    def grant_permissions(self, backend: EmulatorBackend) -> None:
        require_dynamic_enabled()
        for perm in GRANTABLE_PERMISSIONS:
            try:
                backend.adb_shell("pm", "grant", self.package, perm)
                self._record("grant", perm)
            except Exception as exc:  # noqa: BLE001 — a perm the app doesn't declare -> skip, don't abort
                self._record("grant", f"{perm} (skipped: {exc.__class__.__name__})", ok=False)

    def ui_walk(self, backend: EmulatorBackend, screens: int = 6) -> None:
        """Scripted UI walk: on each screen, fill visible text fields with seeded FAKE PII and tap a
        forward-progress control (Allow / Continue / Login / …) to advance the first-run flow. This is
        the reproducible baseline; the VLM operator (AI edge) does the same but understands the pixels.
        Stops early when a screen offers nothing new to progress."""
        require_dynamic_enabled()
        for _ in range(screens):
            nodes = self._dump_nodes(backend)
            if not nodes:
                break
            progressed = False
            for n in nodes:                                # 1. fill text fields with fake data
                if "edittext" in n["cls"].lower():
                    value = self._fake_for(n)
                    backend.adb_shell("input", "tap", str(n["centre"][0]), str(n["centre"][1]))
                    backend.adb_shell("input", "text", value.replace(" ", "%s"))
                    self._record("ui", f"fill {n['rid'] or n['text'] or 'field'}={value}")
                    progressed = True
            button = self._forward_button(nodes)           # 2. tap a forward control
            if button:
                backend.adb_shell("input", "tap", str(button["centre"][0]), str(button["centre"][1]))
                self._record("ui", f"tap '{button['text'] or button['rid']}'")
                progressed = True
            if not progressed:
                break

    def monkey_tail(self, backend: EmulatorBackend, events: int = 200) -> None:
        """A bounded, fixed-SEED `monkey` run for residual coverage (reproducible: `-s 42`)."""
        require_dynamic_enabled()
        backend.adb_shell("monkey", "-p", self.package, "-s", "42",
                          "--throttle", "300", "--pct-syskeys", "0", str(events))
        self._record("monkey", f"{events} pseudo-random UI events (fixed seed 42)")

    def trigger_telephony(self, backend: EmulatorBackend) -> None:
        """Manufacture the external triggers trigger-gated malware waits for: a fake incoming SMS (the
        OTP an SMS-stealer relays), a location fix and a power event — via the emulator console — plus
        BOOT_COMPLETED / USER_PRESENT broadcasts. Console triggers are AVD-only; a container backend has
        no console, so those degrade to an auditable ok=False step instead of aborting. FAKE data only."""
        require_dynamic_enabled()
        for kind, args, detail in (
            ("sms", ("sms", "send", "+919111111111", "OTP 000000 do not share"), "console sms +919111111111"),
            ("geo", ("geo", "fix", "77.59", "12.97"), "console geo fix (Bengaluru)"),
            ("power", ("power", "ac", "off"), "console power ac off"),
        ):
            try:
                backend.emu_console(*args)
                self._record(kind, detail)
            except Exception as exc:  # noqa: BLE001 — no console (container) -> degrade, do not abort
                self._record(kind, f"{detail} (no console: {exc.__class__.__name__})", ok=False)
        for action in ("android.intent.action.BOOT_COMPLETED", "android.intent.action.USER_PRESENT"):
            backend.adb_shell("am", "broadcast", "-a", action)
            self._record("broadcast", action.rsplit(".", 1)[-1])

    # -------------------------------------------------------------- ui helpers
    def _dump_nodes(self, backend: EmulatorBackend) -> list[dict[str, Any]]:
        backend.adb_shell("uiautomator", "dump", "/sdcard/ui.xml")
        return _parse_ui_nodes(backend.adb_shell("cat", "/sdcard/ui.xml"))

    def _fake_for(self, node: dict[str, Any]) -> str:
        hay = (node["rid"] + " " + node["text"]).lower()
        for hint, key in _FIELD_HINTS:
            if hint in hay:
                return SEEDED_FAKE_PII.get(key, SEEDED_FAKE_PII["name"])
        return SEEDED_FAKE_PII["name"]

    def _forward_button(self, nodes: list[dict[str, Any]]) -> dict[str, Any] | None:
        for n in nodes:
            if n["clickable"] and any(w in n["text"].lower() for w in _FORWARD_WORDS):
                return n
        return None

    # ------------------------------------------------------------------ util
    def _record(self, kind: str, detail: str, ok: bool = True) -> StimStep:
        step = StimStep(kind=kind, detail=detail, host_ts=time.time(), ok=ok)
        self.steps.append(step)
        return step

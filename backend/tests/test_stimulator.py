"""Unit tests for the deterministic Stimulator — the layer that DRIVES + POKES the installed app so
trigger-gated payloads fire (grant perms, walk the UI with fake PII, monkey, manufacture SMS/geo/power +
broadcasts). Driven through a fake backend; no emulator/adb/console is touched. Every method is gated by
`require_dynamic_enabled()`, flipped here the way the segmented box would.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from app.config import Settings

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from engine.dynamic.stimulator import Stimulator  # noqa: E402

_UI_XML = """<?xml version='1.0' encoding='UTF-8'?>
<hierarchy rotation="0">
  <node text="" resource-id="com.x:id/phone" class="android.widget.EditText" clickable="true" bounds="[10,20][300,80]"/>
  <node text="Continue" resource-id="com.x:id/next" class="android.widget.Button" clickable="true" bounds="[100,400][300,470]"/>
  <node text="Welcome" resource-id="" class="android.widget.TextView" clickable="false" bounds="[0,0][50,50]"/>
</hierarchy>"""


class _FakeBackend:
    name = "fake"

    def __init__(self, ui_xml=_UI_XML, console_ok=True):
        self.calls: list[tuple] = []
        self.ui_xml = ui_xml
        self.console_ok = console_ok

    def adb_shell(self, *args):
        self.calls.append(("adb_shell", *args))
        return self.ui_xml if args[:1] == ("cat",) else ""

    def emu_console(self, *args):
        self.calls.append(("emu", *args))
        if not self.console_ok:
            raise RuntimeError("no console (container backend)")
        return ""


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setattr("app.config.get_settings", lambda: Settings(enable_dynamic=True))


def _shells(b):
    return [c for c in b.calls if c[0] == "adb_shell"]


# ------------------------------------------------------------------ ui_walk ---
def test_ui_walk_fills_fields_with_fake_pii_and_taps_forward(enabled):
    b = _FakeBackend()
    st = Stimulator(package="com.x")
    st.ui_walk(b, screens=1)
    sh = _shells(b)
    assert any(c[1:4] == ("uiautomator", "dump", "/sdcard/ui.xml") for c in sh)   # dumped the screen
    assert any(c[1:3] == ("input", "text") and "919000000000" in c[3] for c in sh)  # phone hint -> fake phone
    assert sum(1 for c in sh if c[1:3] == ("input", "tap")) >= 2                   # field + forward button
    assert [s.kind for s in st.steps].count("ui") >= 2


def test_ui_walk_stops_on_empty_screen(enabled):
    st = Stimulator(package="com.x")
    st.ui_walk(_FakeBackend(ui_xml="<hierarchy></hierarchy>"), screens=4)
    assert st.steps == []   # nothing to progress -> no actions recorded


# ------------------------------------------------------------------ monkey ----
def test_monkey_tail_uses_a_fixed_seed(enabled):
    b = _FakeBackend()
    st = Stimulator(package="com.x")
    st.monkey_tail(b, events=50)
    monkey = next(c for c in _shells(b) if "monkey" in c)
    assert "-s" in monkey and "42" in monkey and "com.x" in monkey   # reproducible
    assert st.steps[-1].kind == "monkey"


# --------------------------------------------------------------- telephony ----
def test_trigger_telephony_sends_console_events_then_broadcasts(enabled):
    b = _FakeBackend(console_ok=True)
    st = Stimulator(package="com.x")
    st.trigger_telephony(b)
    emus = [c for c in b.calls if c[0] == "emu"]
    assert any(c[1:3] == ("sms", "send") for c in emus)    # fake incoming SMS (the OTP a stealer relays)
    assert any(c[1:3] == ("geo", "fix") for c in emus)
    assert any(c[1] == "am" and "android.intent.action.BOOT_COMPLETED" in c for c in _shells(b))
    assert all(s.ok for s in st.steps if s.kind in ("sms", "geo", "power"))


def test_trigger_telephony_degrades_without_a_console(enabled):
    b = _FakeBackend(console_ok=False)   # container backend: emu_console raises
    st = Stimulator(package="com.x")
    st.trigger_telephony(b)
    sms = next(s for s in st.steps if s.kind == "sms")
    assert sms.ok is False and "no console" in sms.detail
    assert any(c[0] == "adb_shell" and c[1] == "am" for c in b.calls)   # broadcasts still fire


# ------------------------------------------------------------------ run -------
def test_run_isolates_a_failing_group(enabled):
    class _Flaky(_FakeBackend):
        def adb_shell(self, *args):
            if args[:1] == ("uiautomator",):
                raise RuntimeError("dump failed")
            return super().adb_shell(*args)

    steps = Stimulator(package="com.x").run(_Flaky())
    kinds = [s.kind for s in steps]
    assert "grant" in kinds and "monkey" in kinds        # groups before + after the failure still ran
    assert any(not s.ok for s in steps)                  # the failure was RECORDED, not raised


def test_plan_is_inert():
    plan = Stimulator(package="com.x").plan()
    assert isinstance(plan, list) and any(p["kind"] == "grant" for p in plan)


# ---------------------------------------------------------------- grants ------
def test_grant_permissions_grants_every_declared_permission(enabled):
    # The analyzer's grant-before-spawn fix (in `_install`) grants exactly this set BEFORE the Frida spawn;
    # the stimulator then re-grants the SAME set here as a harmless idempotent no-op. Lock the set so the two
    # stay in lock-step (a payload blocked on an ungranted runtime prompt is a coverage hole).
    from engine.dynamic.stimulator import GRANTABLE_PERMISSIONS

    b = _FakeBackend()
    st = Stimulator(package="com.x")
    st.grant_permissions(b)
    granted = {c[4] for c in _shells(b) if c[1:3] == ("pm", "grant")}   # (adb_shell, pm, grant, pkg, PERM)
    assert granted == set(GRANTABLE_PERMISSIONS)
    assert st.steps and all(s.kind == "grant" for s in st.steps)

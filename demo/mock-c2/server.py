"""Mock command-and-control server for the (self-authored, benign) demo APK — CODE ONLY, do not run in CI.

This is a lab stand-in so the demo `fake-loan-app` has a controlled endpoint to "phone home" to,
letting the pipeline demonstrate SSL_write recovery + beaconing against traffic *we* generate.

SAFETY:
  * It only ever receives SEEDED FAKE data from our own demo app — never real victim PII.
  * It never relays anything anywhere. It just logs what it received so you can show the "attacker view".
  * For the demo it is tunnelled via ngrok so the destination is a real *.ngrok-free.app (which also
    trips the tool's tunnel-host detector — a nice, honest demonstration).
  * It is NOT part of the analysis pipeline and is never executed by the test suite.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from flask import Flask, jsonify, request  # type: ignore[import-not-found]

app = Flask(__name__)
_LOG: list[dict] = []


def _record(kind: str) -> dict:
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "kind": kind,
        "remote": request.remote_addr,
        "path": request.path,
        "headers": {k: v for k, v in request.headers.items() if k.lower() != "authorization"},
        "body": request.get_data(as_text=True)[:4096],
    }
    _LOG.append(entry)
    return entry


@app.post("/config")
def config():
    """Remote config — the demo app fetches its (decoy) settings here."""
    _record("config")
    return jsonify({"beacon_interval_s": 30, "exfil": "/exfil"})


@app.post("/checkin")
def checkin():
    """Low-volume beacon endpoint (drives the beaconing detector)."""
    _record("checkin")
    return jsonify({"ok": True, "cmd": "noop"})


@app.post("/exfil")
def exfil():
    """Where the demo app POSTs its (seeded fake) 'stolen' data."""
    _record("exfil")
    return jsonify({"received": True})


@app.get("/attacker-view")
def attacker_view():
    """Show everything the mock C2 received — for the demo narrative only."""
    return jsonify(_LOG)


if __name__ == "__main__":  # pragma: no cover - never run in CI
    print("Mock C2 (demo stand-in). Seeded fake data only. Do NOT point real malware here.")
    print(json.dumps({"endpoints": ["/config", "/checkin", "/exfil", "/attacker-view"]}))
    app.run(host="127.0.0.1", port=8081)

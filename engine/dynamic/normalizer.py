"""Normalize a raw dynamic-run capture into a schema-valid `behavior.v1` `BehaviorReport`.

This is the one *deterministic, unit-tested* unit of the dynamic engine. Everything upstream of it
(`analyzer.py`, `backends.py`, `network.py`, `stimulator.py`, the Frida `hooks/*.js`) is
code-only-never-executed plumbing that drives a live emulator; this module takes whatever those
produced — raw Frida `send()` events + streamed `logcat` lines + a run-metadata bundle — and merges
them into the frozen contract the rest of the pipeline consumes (`app.schemas.BehaviorReport`).

INVARIANTS (enforced by tests + the honesty lints):
  * **NO LLM / AI here.** Pure merge + rule tables → reproducible and explainable to an examiner.
  * **ALWAYS return a schema-valid `BehaviorReport`** — even on empty, partial, or malformed input.
    A bad event is skipped (not fatal); a total failure yields a degraded-but-valid report carrying
    a `normalizer_failed` degradation. The dynamic engine must never wedge the pipeline.
  * **Host-clock stamping.** Every event's `ts` is the HOST clock at receipt (the Python
    `on_message` handler stamps each Frida message; logcat lines are stamped from the guest clock
    which is re-synced to the host at provisioning). `rel_ts` (seconds since app resume) is marked
    APPROXIMATE — it is a convenience for the timeline, never a correlation key.
  * **`degradations[]` distinguishes tool-FAILURE from malware-DORMANCY** (see the taxonomy below).
    Absence of observed behaviour is **never** "clean": a dormant / under-exercised / evasive run is
    surfaced as `low_coverage` or `possible_sandbox_evasion` so the scorer keeps it INCONCLUSIVE.
  * **The `SSL_write` binding is preserved verbatim** (`api="SSL_write"`, `net.decrypted=True`,
    pid/fd/dst/plaintext in `args`/`net`) so it stays the PRIMARY correlation key downstream; time
    correlation is only a fallback.
"""
from __future__ import annotations

import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.schemas import (
    SCHEMA_VERSION,
    BehaviorArtifacts,
    BehaviorEvent,
    BehaviorReport,
    EventCategory,
    EventSource,
    HttpInfo,
    NetInfo,
    RunMeta,
)
from app.tracing import log_event, stage

# =========================================================== thresholds =====
# Kept in lock-step with the scorer's COVERAGE_ADEQUATE so "adequate here" == "adequate there".
COVERAGE_ADEQUATE = 0.20

# Categories that count as the app actually *doing* something sensitive on-device. Used both to
# compute `sensitive_apis_reached` and to decide dormancy ("stimulated yet silent").
SENSITIVE_CATEGORIES: frozenset[EventCategory] = frozenset({
    EventCategory.network, EventCategory.dns, EventCategory.tls, EventCategory.sms_send,
    EventCategory.device_id, EventCategory.provider_read, EventCategory.code_load,
    EventCategory.crypto, EventCategory.file_write, EventCategory.recon,
})

# Categories that are bookkeeping, not behaviour (their presence never rebuts dormancy).
_NON_BEHAVIOUR = frozenset({
    EventCategory.lifecycle, EventCategory.stimulus, EventCategory.permission, EventCategory.process,
})


# =========================================================== degradations ===
class Degradation:
    """Canonical degradation strings. Split into tool-FAILURE vs malware-DORMANCY so an examiner can
    tell "our instrumentation came up short" apart from "the sample deliberately did nothing"."""

    # --- tool-FAILURE: the harness, not the sample, underperformed -----------
    FRIDA_ATTACH_FAILED = "frida_attach_failed"
    HOOK_LOAD_FAILED = "hook_load_failed"            # suffixed ":<hook>" per failed script
    INSTRUMENTATION_INCOMPLETE = "instrumentation_incomplete"
    PCAP_CAPTURE_FAILED = "pcap_capture_failed"
    LOGCAT_CAPTURE_FAILED = "logcat_capture_failed"
    TEARDOWN_INCOMPLETE = "teardown_incomplete"
    NORMALIZER_FAILED = "normalizer_failed"

    # --- malware-DORMANCY / coverage: absence of behaviour, NEVER "clean" ----
    LOW_COVERAGE = "low_coverage"
    POSSIBLE_SANDBOX_EVASION = "possible_sandbox_evasion"
    NO_NETWORK_OBSERVED = "no_network_observed"


_TOOL_FAILURE: frozenset[str] = frozenset({
    Degradation.FRIDA_ATTACH_FAILED, Degradation.HOOK_LOAD_FAILED,
    Degradation.INSTRUMENTATION_INCOMPLETE, Degradation.PCAP_CAPTURE_FAILED,
    Degradation.LOGCAT_CAPTURE_FAILED, Degradation.TEARDOWN_INCOMPLETE,
    Degradation.NORMALIZER_FAILED,
})
_DORMANCY: frozenset[str] = frozenset({
    Degradation.LOW_COVERAGE, Degradation.POSSIBLE_SANDBOX_EVASION, Degradation.NO_NETWORK_OBSERVED,
})


def degradation_class(degradation: str) -> str:
    """Classify a degradation string as 'tool_failure', 'dormancy', or 'other'.

    Parametrized degradations (e.g. ``hook_load_failed:ssl_write``) classify by their base token, so
    a consumer never has to know the suffix scheme.
    """
    base = degradation.split(":", 1)[0]
    if base in _TOOL_FAILURE:
        return "tool_failure"
    if base in _DORMANCY:
        return "dormancy"
    return "other"


# =========================================================== raw contract ===
@dataclass
class RawCapture:
    """What `analyzer.COLLECT` hands the normalizer. Everything is optional/defaulted so a half-dead
    run still normalizes. `frida_events` are the raw dicts each hook `send()`s (already stamped with
    a host-clock `host_ts` by the `on_message` handler); `logcat_lines` are raw `-v time` text."""

    sample_id: str = ""
    package: str = ""
    frida_events: list[Any] = field(default_factory=list)
    logcat_lines: list[Any] = field(default_factory=list)
    run_meta: dict[str, Any] = field(default_factory=dict)
    tool_status: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def coerce(cls, raw: RawCapture | Mapping[str, Any] | None) -> RawCapture:
        """Best-effort coercion — never raises on shape. Wrong-typed fields degrade to empty."""
        if isinstance(raw, cls):
            return raw
        if not isinstance(raw, Mapping):
            return cls()
        return cls(
            sample_id=str(raw.get("sample_id") or ""),
            package=str(raw.get("package") or ""),
            frida_events=_as_list(raw.get("frida_events")),
            logcat_lines=_as_list(raw.get("logcat_lines")),
            run_meta=_as_dict(raw.get("run_meta")),
            tool_status=_as_dict(raw.get("tool_status")),
            artifacts=_as_dict(raw.get("artifacts")),
        )


# =========================================================== public API =====
def normalize(raw: RawCapture | Mapping[str, Any] | None, *, now: float | None = None) -> BehaviorReport:
    """Merge a raw capture into a schema-valid `behavior.v1` `BehaviorReport`.

    This function is total: any exception is caught and turned into a degraded-but-valid report so
    the pipeline is never wedged by a malformed capture.
    """
    cap = RawCapture.coerce(raw)
    with stage("dynamic_normalizer", sample=cap.sample_id or "-"):
        try:
            report = _normalize(cap, now if now is not None else time.time())
        except Exception as exc:  # invariant: always emit a valid report
            log_event("dynamic_normalizer", "normalize_failed", error=repr(exc))
            report = _degraded_report(cap, exc)
        log_event(
            "dynamic_normalizer", "normalized",
            events=len(report.events), coverage=round(report.run.coverage, 3),
            degradations=report.run.degradations,
        )
        return report


# =========================================================== core merge =====
def _normalize(cap: RawCapture, now: float) -> BehaviorReport:
    run_meta = cap.run_meta
    started_at = run_meta.get("started_at")
    resume_epoch = _resume_epoch(cap, started_at, now)
    # Stamp logcat off the SAME clock the Frida events use (resume_epoch), so a `-v time` line with
    # no year never lands in a different year than the host-stamped Frida events.
    year = _year_of(resume_epoch)

    merged: list[tuple[float, int, BehaviorEvent]] = []
    skipped = 0

    for idx, raw_ev in enumerate(cap.frida_events):
        built = _event_from_frida(raw_ev, resume_epoch, now, idx)
        if built is None:
            skipped += 1
            continue
        merged.append(built)

    logcat_base = merged[-1][0] if merged else resume_epoch
    for idx, line in enumerate(cap.logcat_lines):
        built = _event_from_logcat(line, year, logcat_base, resume_epoch, idx)
        if built is not None:
            merged.append(built)

    # order by host clock, tie-break on arrival index → stable, then re-sequence 1..N
    merged.sort(key=lambda t: (t[0], t[1]))
    events: list[BehaviorEvent] = []
    for seq, (_, _, ev) in enumerate(merged, start=1):
        ev.seq = seq
        events.append(ev)

    run = _build_run(cap, events, started_at, skipped)
    artifacts = _build_artifacts(cap.artifacts)
    return BehaviorReport(
        schema_version=SCHEMA_VERSION,
        sample_id=cap.sample_id or run_meta.get("sample_id", "") or "unknown",
        package=cap.package or run_meta.get("package", ""),
        run=run,
        events=events,
        artifacts=artifacts,
    )


# =========================================================== frida events ===
# hook name -> default category (api-level overrides applied in `_categorize`).
_HOOK_CATEGORY: dict[str, EventCategory] = {
    "ssl_write": EventCategory.network,
    "ssl_read": EventCategory.network,
    "net_urls": EventCategory.network,
    "okhttp": EventCategory.network,
    "getaddrinfo": EventCategory.dns,
    "dns_resolve": EventCategory.dns,
    "telephony": EventCategory.device_id,
    "content_provider": EventCategory.provider_read,
    "crypto": EventCategory.crypto,
    "dexload": EventCategory.code_load,
    "anti_evasion": EventCategory.recon,
    "file": EventCategory.file_write,
    "process": EventCategory.process,
}
_NETWORK_HOOKS = frozenset({"ssl_write", "ssl_read", "net_urls", "okhttp"})


def _event_from_frida(
    raw_ev: Any, resume_epoch: float, now: float, idx: int,
) -> tuple[float, int, BehaviorEvent] | None:
    """Map one raw Frida `send()` payload to a `BehaviorEvent`. Returns None for un-parseable input
    (the caller counts it as a skip → `instrumentation_incomplete`)."""
    if not isinstance(raw_ev, Mapping):
        return None
    try:
        hook = str(raw_ev.get("hook") or raw_ev.get("source") or "").lower()
        ts = _host_ts(raw_ev, resume_epoch, now, idx)
        args = _as_dict(raw_ev.get("args"))
        category = _categorize(hook, raw_ev, args)
        source = _as_source(raw_ev.get("source"), default=EventSource.frida)
        api = str(raw_ev.get("api") or _default_api(hook, args) or "")
        net = _build_net(raw_ev.get("net"), args, hook, category)
        rel = raw_ev.get("rel_ts")
        rel_ts = float(rel) if _is_number(rel) else round(ts - resume_epoch, 3)
        ev = BehaviorEvent(
            seq=0,  # assigned after the global sort
            ts=ts,
            rel_ts=rel_ts,
            source=source,
            category=category,
            api=api,
            summary=str(raw_ev.get("summary") or ""),
            args=args,
            net=net,
            attack_hint=_as_str_list(raw_ev.get("attack_hint")),
            severity_hint=_opt_str(raw_ev.get("severity_hint")),
            pid=_opt_int(raw_ev.get("pid")),
            evidence_ref=_opt_str(raw_ev.get("evidence_ref")) or (f"frida:{hook}" if hook else None),
        )
        return (ts, idx, ev)
    except Exception:
        return None


def _categorize(hook: str, raw_ev: Mapping[str, Any], args: dict[str, Any]) -> EventCategory:
    explicit = raw_ev.get("category")
    if explicit is not None:
        return _as_category(explicit, default=_HOOK_CATEGORY.get(hook, EventCategory.process))
    api = str(raw_ev.get("api") or _default_api(hook, args) or "").lower()
    if hook == "telephony":
        if "sendtext" in api or "sendmultipart" in api or "sms" in api:
            return EventCategory.sms_send
        return EventCategory.device_id
    if hook == "anti_evasion":
        # a spoof that observed the app probing an emulator indicator is a recon/evasion signal
        return EventCategory.recon
    return _HOOK_CATEGORY.get(hook, EventCategory.process)


def _default_api(hook: str, args: dict[str, Any]) -> str | None:
    if hook == "ssl_write":
        return "SSL_read" if str(args.get("direction", "")).lower() == "read" else "SSL_write"
    if hook == "ssl_read":
        return "SSL_read"
    return None


def _build_net(raw_net: Any, args: dict[str, Any], hook: str, category: EventCategory) -> NetInfo | None:
    """Build the `NetInfo` block. `SSL_write`/`SSL_read` carry the authoritative decrypted binding;
    `net_urls` carries the pre-encryption request target (not itself proof of decryption)."""
    if isinstance(raw_net, Mapping):
        return _net_from_mapping(raw_net, hook)
    if hook not in _NETWORK_HOOKS and category is not EventCategory.network:
        return None
    host = _opt_str(args.get("host"))
    uri = _opt_str(args.get("uri"))
    url = _opt_str(args.get("url"))
    if url and not host:
        host, uri = _split_url(url, uri)
    decrypted = hook in ("ssl_write", "ssl_read")
    http = None
    if any(args.get(k) is not None for k in ("method", "uri", "status", "user_agent", "req_len", "resp_len")) or uri:
        http = HttpInfo(
            method=_opt_str(args.get("method")),
            status=_opt_int(args.get("status")),
            uri=uri,
            user_agent=_opt_str(args.get("user_agent")),
            req_len=_opt_int(args.get("req_len") or args.get("len")),
            resp_len=_opt_int(args.get("resp_len")),
        )
    if not any([host, args.get("dst_ip"), args.get("sni"), http]):
        return None
    return NetInfo(
        host=host, dst_ip=_opt_str(args.get("dst_ip")), dst_port=_opt_int(args.get("dst_port")),
        sni=_opt_str(args.get("sni")), decrypted=decrypted, http=http,
    )


def _net_from_mapping(raw_net: Mapping[str, Any], hook: str) -> NetInfo:
    http_raw = raw_net.get("http")
    http = None
    if isinstance(http_raw, Mapping):
        http = HttpInfo(
            method=_opt_str(http_raw.get("method")),
            status=_opt_int(http_raw.get("status")),
            uri=_opt_str(http_raw.get("uri")),
            user_agent=_opt_str(http_raw.get("user_agent")),
            req_len=_opt_int(http_raw.get("req_len")),
            resp_len=_opt_int(http_raw.get("resp_len")),
        )
    decrypted = bool(raw_net.get("decrypted")) or hook in ("ssl_write", "ssl_read")
    return NetInfo(
        host=_opt_str(raw_net.get("host")), dst_ip=_opt_str(raw_net.get("dst_ip")),
        dst_port=_opt_int(raw_net.get("dst_port")), sni=_opt_str(raw_net.get("sni")),
        decrypted=decrypted, http=http,
    )


# =========================================================== logcat ========
# `adb logcat -v time`:  MM-DD HH:MM:SS.mmm  PID  TID  LEVEL TAG: message
_LOGCAT_RE = re.compile(
    r"^(?P<mon>\d{2})-(?P<day>\d{2})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\.(?P<ms>\d{3})\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<lvl>[VDIWEF])\s+(?P<tag>[^:]+):\s?(?P<msg>.*)$"
)
# Only load-bearing logcat lines are surfaced — logcat is noisy and is a FALLBACK signal, not a hook.
_CRASH_MARKERS = ("FATAL EXCEPTION", "ANR in", "signal 11 (SIGSEGV)", "signal 6 (SIGABRT)",
                  "System.exit", "Fatal signal")
_PROC_MARKERS = ("Start proc", "Displayed ")


def _event_from_logcat(
    line: Any, year: int, base_ts: float, resume_epoch: float, idx: int,
) -> tuple[float, int, BehaviorEvent] | None:
    if not isinstance(line, str):
        return None
    text = line.rstrip("\n")
    blob = text.lower()
    is_crash = any(mark.lower() in blob for mark in _CRASH_MARKERS)
    is_proc = any(mark.lower() in blob for mark in _PROC_MARKERS)
    if not (is_crash or is_proc):
        return None  # skip routine logcat noise
    m = _LOGCAT_RE.match(text)
    if m:
        ts = _logcat_epoch(m, year, base_ts, idx)
        pid = _opt_int(m.group("pid"))
        tag = m.group("tag").strip()
        msg = m.group("msg").strip()
    else:
        ts = base_ts + 0.001 * (idx + 1)
        pid, tag, msg = None, "logcat", text.strip()
    category = EventCategory.crash if is_crash else EventCategory.process
    ev = BehaviorEvent(
        seq=0, ts=ts, rel_ts=round(ts - resume_epoch, 3),
        source=EventSource.logcat, category=category,
        api=tag, summary=msg[:400],
        attack_hint=["T1633"] if (is_crash and "exit" in blob) else [],
        pid=pid, evidence_ref="logcat",
    )
    # +1e6 on the index keeps logcat arrival-order distinct from Frida indices at equal timestamps
    return (ts, 1_000_000 + idx, ev)


def _logcat_epoch(m: re.Match[str], year: int, base_ts: float, idx: int) -> float:
    try:
        dt = datetime(
            year, int(m.group("mon")), int(m.group("day")), int(m.group("h")),
            int(m.group("m")), int(m.group("s")), int(m.group("ms")) * 1000, tzinfo=UTC,
        )
        return dt.timestamp()
    except (ValueError, OverflowError):
        return base_ts + 0.001 * (idx + 1)


# =========================================================== run meta =======
def _build_run(cap: RawCapture, events: list[BehaviorEvent], started_at: Any, skipped: int) -> RunMeta:
    meta = cap.run_meta
    status = cap.tool_status

    behavioural = [e for e in events if e.category in SENSITIVE_CATEGORIES]
    net_events = [e for e in events if e.category is EventCategory.network]
    launched = _launched(events, meta)
    stimulated = _stimulated(events, meta)
    emulator_fired = bool(meta.get("emulator_detection_fired")) or any(
        e.category is EventCategory.recon for e in events
    )

    activities = _opt_int(meta.get("activities_exercised"))
    if activities is None:
        activities = sum(1 for e in events if e.category is EventCategory.lifecycle)
    sensitive_reached = _opt_int(meta.get("sensitive_apis_reached"))
    if sensitive_reached is None:
        sensitive_reached = len({(e.category.value, e.api) for e in behavioural})

    coverage = _coverage(meta, activities, sensitive_reached)
    authoritative = any(e.api == "SSL_write" and e.net and e.net.decrypted for e in events)
    confidence = _confidence(meta, coverage, authoritative, emulator_fired)

    degradations = _degradations(
        cap, status, coverage, launched, stimulated, emulator_fired,
        bool(behavioural), bool(net_events), skipped,
    )

    return RunMeta(
        started_at=started_at if isinstance(started_at, str) else _iso(_first_ts(events)),
        backend=str(meta.get("backend") or "native_hvf"),
        api_level=_opt_int(meta.get("api_level")),
        abi=_opt_str(meta.get("abi")),
        egress_policy=str(meta.get("egress_policy") or "OFFLINE_SINKHOLE"),
        analysis_window_sec=_opt_int(meta.get("analysis_window_sec")) or 120,
        coverage=coverage,
        dynamic_confidence=confidence,
        activities_exercised=activities,
        sensitive_apis_reached=sensitive_reached,
        emulator_detection_fired=emulator_fired,
        degradations=degradations,
    )


def _degradations(
    cap: RawCapture, status: dict[str, Any], coverage: float, launched: bool, stimulated: bool,
    emulator_fired: bool, has_behaviour: bool, has_network: bool, skipped: int,
) -> list[str]:
    """Build `degradations[]`, keeping tool-FAILURE and malware-DORMANCY strictly distinct."""
    out: list[str] = list(_as_str_list(cap.run_meta.get("degradations")))

    # --- tool-FAILURE (the harness underperformed) ---------------------------
    frida_attached = status.get("frida_attached", True)
    if frida_attached is False:
        out.append(Degradation.FRIDA_ATTACH_FAILED)
    for hook in _as_str_list(status.get("hooks_failed")):
        out.append(f"{Degradation.HOOK_LOAD_FAILED}:{hook}")
    if (status.get("hooks_failed") or skipped) and frida_attached is not False:
        out.append(Degradation.INSTRUMENTATION_INCOMPLETE)
    if status.get("pcap_captured") is False:
        out.append(Degradation.PCAP_CAPTURE_FAILED)
    if status.get("logcat_captured") is False:
        out.append(Degradation.LOGCAT_CAPTURE_FAILED)
    if status.get("teardown_ok") is False:
        out.append(Degradation.TEARDOWN_INCOMPLETE)

    # --- malware-DORMANCY / coverage (absence of behaviour is NEVER "clean") --
    adequate = coverage >= COVERAGE_ADEQUATE
    if emulator_fired:
        out.append(Degradation.POSSIBLE_SANDBOX_EVASION)
    elif launched and stimulated and not has_behaviour and adequate:
        # we DID exercise the app and it still did nothing → suspicious silence
        out.append(Degradation.POSSIBLE_SANDBOX_EVASION)
    elif not adequate:
        out.append(Degradation.LOW_COVERAGE)
    if has_behaviour and not has_network and Degradation.POSSIBLE_SANDBOX_EVASION not in out:
        out.append(Degradation.NO_NETWORK_OBSERVED)

    return _dedupe(out)


# =========================================================== degraded path ==
def _degraded_report(cap: RawCapture, exc: Exception) -> BehaviorReport:
    """Last-resort valid report when merging itself blew up — the always-emit invariant."""
    meta = cap.run_meta if isinstance(cap.run_meta, dict) else {}
    run = RunMeta(
        started_at=meta.get("started_at") if isinstance(meta.get("started_at"), str) else None,
        backend=str(meta.get("backend") or "native_hvf"),
        egress_policy=str(meta.get("egress_policy") or "OFFLINE_SINKHOLE"),
        coverage=0.0,
        dynamic_confidence=0.0,
        degradations=[Degradation.NORMALIZER_FAILED, Degradation.LOW_COVERAGE],
    )
    return BehaviorReport(
        schema_version=SCHEMA_VERSION,
        sample_id=cap.sample_id or "unknown",
        package=cap.package or "",
        run=run,
        events=[],
        artifacts=_build_artifacts(cap.artifacts if isinstance(cap.artifacts, dict) else {}),
    )


def _build_artifacts(raw: dict[str, Any]) -> BehaviorArtifacts:
    return BehaviorArtifacts(
        pcap=_opt_str(raw.get("pcap")),
        http_flows=_opt_str(raw.get("http_flows")),
        mitm_flows=_opt_str(raw.get("mitm_flows")),
        logcat=_opt_str(raw.get("logcat")),
        screenshots=_as_str_list(raw.get("screenshots")),
        dumps=_as_str_list(raw.get("dumps")),
    )


# =========================================================== small helpers ==
def _launched(events: list[BehaviorEvent], meta: dict[str, Any]) -> bool:
    if _opt_int(meta.get("activities_exercised")):
        return True
    return any(e.category is EventCategory.lifecycle for e in events)


def _stimulated(events: list[BehaviorEvent], meta: dict[str, Any]) -> bool:
    if meta.get("stimulations") or _opt_int(meta.get("activities_exercised")):
        return True
    return any(e.category is EventCategory.stimulus for e in events)


def _coverage(meta: dict[str, Any], activities: int, sensitive: int) -> float:
    given = meta.get("coverage")
    if _is_number(given):
        return round(_clamp01(float(given)), 4)
    # deterministic fallback estimate — monotone in activities + sensitive APIs reached
    return round(_clamp01(0.10 * activities + 0.08 * sensitive), 4)


def _confidence(meta: dict[str, Any], coverage: float, authoritative: bool, emulator_fired: bool) -> float:
    given = meta.get("dynamic_confidence")
    if _is_number(given):
        return round(_clamp01(float(given)), 4)
    base = 0.6 * coverage + (0.4 if authoritative else 0.0)
    if emulator_fired:
        base *= 0.5  # we cannot trust silence from a sample that fingerprinted the sandbox
    return round(_clamp01(base), 4)


def _resume_epoch(cap: RawCapture, started_at: Any, now: float) -> float:
    meta = cap.run_meta
    for candidate in (meta.get("app_resume_epoch"), meta.get("boot_epoch")):
        if _is_number(candidate):
            return float(candidate)
    stamps = [
        _host_ts(ev, 0.0, now, i)
        for i, ev in enumerate(cap.frida_events)
        if isinstance(ev, Mapping) and _is_number(ev.get("host_ts"))
    ]
    if stamps:
        return min(stamps)
    if isinstance(started_at, str):
        epoch = _epoch_from_iso(started_at)
        if epoch is not None:
            return epoch
    return now


def _host_ts(raw_ev: Mapping[str, Any], resume_epoch: float, now: float, idx: int) -> float:
    val = raw_ev.get("host_ts")
    if _is_number(val):
        return float(val)
    val = raw_ev.get("ts")
    if _is_number(val):
        return float(val)
    rel = raw_ev.get("rel_ts")
    if _is_number(rel):
        return round(resume_epoch + float(rel), 6)
    # no clock at all: keep arrival order deterministic relative to the run start
    return round((resume_epoch or now) + 0.001 * (idx + 1), 6)


def _first_ts(events: list[BehaviorEvent]) -> float:
    return events[0].ts if events else time.time()


def _year_of(resume_epoch: float) -> int:
    return datetime.fromtimestamp(resume_epoch or time.time(), tz=UTC).year


def _split_url(url: str, uri: str | None) -> tuple[str | None, str | None]:
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        host = parts.hostname
        path = parts.path + (("?" + parts.query) if parts.query else "")
        return (host or None, uri or (path or None))
    except ValueError:
        return (None, uri)


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat().replace("+00:00", "Z")


def _epoch_from_iso(value: str) -> float | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _as_category(value: Any, default: EventCategory) -> EventCategory:
    try:
        return EventCategory(str(value))
    except ValueError:
        return default


def _as_source(value: Any, default: EventSource) -> EventSource:
    try:
        return EventSource(str(value))
    except ValueError:
        return default


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _as_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else []


def _as_dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _as_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(v) for v in value if v is not None]


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text or None


def _opt_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _clamp01(value: float) -> float:
    return 0.0 if value < 0 else 1.0 if value > 1 else value

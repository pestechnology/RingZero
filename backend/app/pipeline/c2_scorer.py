"""Correlation + conjunctive, coverage-gated C2 scoring — the deterministic decider.

INVARIANTS (enforced by tests + honesty lints):
  * NO LLM here. Pure code → reproducible + explainable.
  * Independence = independent LINES (destination / payload / behaviour), not categories.
    Signals about the SAME flow don't double-count.
  * Destination-badness is HOST-level (bad ASN / direct-IP-no-DNS / DGA / tunnel), never brand
    (api.telegram.org is a *channel*, not independently bad).
  * Coverage-gated: a dormant / low-coverage run is INCONCLUSIVE — never LOW / "clean".
  * ≥2 independent lines is *necessary, not automatically sufficient* (FP guards can pull down).
  * Evidence-degraded escape hatch: a single evasion-consistent signal (detect-then-exit) → HIGH.
"""
from __future__ import annotations

import ipaddress
import re

from app.schemas import (
    BehaviorEvent,
    BehaviorReport,
    Binding,
    C2Candidate,
    CorrelationClass,
    Coverage,
    Endpoint,
    EventCategory,
    EventSource,
    EvidenceLine,
    HttpInfo,
    InvestigativePriority,
    NetInfo,
    NetworkResult,
    ScoreResult,
    SignalHit,
    StaticResult,
)
from app.tracing import log_event, stage

COVERAGE_ADEQUATE = 0.20

# Host-level benign infrastructure — suppressed unless a strong pattern fires (analytics/CDN/SDKs).
BENIGN_HOST_SUFFIXES = (
    "firebaseio.com", "firebase.google.com", "app-measurement.com", "crashlytics.com",
    "cloudfront.net", "gstatic.com", "googleapis.com", "google-analytics.com",
    "doubleclick.net", "fbcdn.net", "sentry.io", "adjust.com", "appsflyer.com", "akamaized.net",
)
# Commodity C2 CHANNELS (brand != badness — used as a *service* label, not a destination signal).
COMMODITY_CHANNELS = {"api.telegram.org": "telegram", "discord.com": "discord", "discordapp.com": "discord"}
TUNNEL_SUFFIXES = ("ngrok-free.app", "ngrok.io", "trycloudflare.com", "serveo.net", "duckdns.org", "no-ip.org")
PII_MARKERS = ("contact", "sms", "imei", "inbox", "subscriber", "address book", "call_log", "getdeviceid")
EXFIL_URI_MARKERS = ("sendmessage", "senddocument", "/gate.php", "/exfil", "/upload")

# Per-signal weights are capped so no single signal alone maxes the score.
_WEIGHTS = {"destination": 34, "payload": 34, "behaviour": 24, "evasion": 55}


def _is_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_public_ip(value: str | None) -> bool:
    """Public routable IP. Private/loopback/link-local/reserved (e.g. 10.0.2.2 emulator, 127.0.0.1)
    are internal, NOT C2-suspicious — they must not fire the direct-IP destination signal."""
    try:
        ip = ipaddress.ip_address(value or "")
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def _host_is_benign(host: str | None) -> bool:
    return bool(host) and host.lower().endswith(BENIGN_HOST_SUFFIXES)


def _host_is_tunnel(host: str | None) -> bool:
    return bool(host) and host.lower().endswith(TUNNEL_SUFFIXES)


def _text_has_pii(*parts: object) -> bool:
    blob = " ".join(str(p) for p in parts if p).lower()
    return any(m in blob for m in PII_MARKERS)


# --------------------------------------------------------------------- app-level behaviour
def _app_harvested_pii(behavior: BehaviorReport, static: StaticResult | None) -> tuple[bool, list[str]]:
    ev: list[str] = []
    for e in behavior.events:
        if e.category.value == "provider_read":
            uri = str(e.args.get("uri", "")).lower()
            if any(k in uri for k in ("contact", "sms", "call")):
                ev.append(f"content-provider harvest: {e.summary}")
        if e.category.value == "device_id":
            ev.append(f"device identifier read: {e.summary}")
    if static:
        combos = getattr(static, "dangerous_combos", []) or []
        if combos:
            ev.append("over-broad permissions with no functional need: " + ", ".join(combos[:3]))
    return (len(ev) > 0, ev)


def _detect_then_exit(behavior: BehaviorReport) -> bool:
    if not behavior.run.emulator_detection_fired:
        return False
    return any(e.category.value == "crash" or "exit" in e.api.lower() for e in behavior.events)


# --------------------------------------------------------------------- correlation
# Static IOC extraction over-collects code identifiers that LOOK like hosts (Kotlin/AndroidX class refs,
# Firebase message keys `google.c.*`, `matcher.group`, `kotlin.int`, `retrofit2.call`). Drop the obvious ones
# so the correlation inventory is a readable list of real endpoints, not decompiler noise.
_CODE_NOISE_PREFIXES = (
    "androidx.", "kotlin.", "kotlinx.", "dispatchers.", "retrofit2.", "okhttp3.", "matcher.", "workspec.",
    "emojicompat.", "typesubtype.", "primary.", "gcm.n.", "google.c.", "google.to", "com.google.",
    "cn.google.", "crashlytics.installation", "firebase.installation",
)


def _plausible_endpoint(key: str) -> bool:
    """Filter mis-extracted code identifiers out of the static endpoint inventory (keep IPs + real hosts)."""
    if _is_ip(key):
        return True
    if any(key == p.rstrip(".") or key.startswith(p) for p in _CODE_NOISE_PREFIXES):
        return False
    if "." not in key:
        return False
    labels = key.split(".")
    tld, sld = labels[-1], labels[-2]
    if not tld.isalpha() or len(tld) < 2 or len(sld) < 2:
        return False
    # decompiler noise: a short second-level label that starts with a digit (e.g. '0g.sv', '0uu.pf')
    return not (len(sld) <= 3 and sld[0].isdigit())


def build_endpoints(static: StaticResult | None, behavior: BehaviorReport | None,
                    network: NetworkResult | None = None) -> dict[str, Endpoint]:
    """Unified endpoint inventory keyed by canonical host|ip, classified BOTH/STATIC_ONLY/DYNAMIC_ONLY.
    Ingests BOTH the frida behavior events and the pcap `NetworkResult` (converged)."""
    static_keys: set[str] = set()
    if static:
        for ioc in static.iocs:
            if ioc.type in ("domain", "ipv4", "ipv6", "url"):
                k = _canonical(ioc.value)
                if _plausible_endpoint(k):
                    static_keys.add(k)

    runtime: dict[str, Endpoint] = {}
    for e in _net_events(behavior, network):
        if not e.net:
            continue
        key = _canonical(e.net.host or e.net.dst_ip or "")
        if not key:
            continue
        ep = runtime.setdefault(key, Endpoint(key=key, host=e.net.host, ip=e.net.dst_ip))
        if e.net.dst_ip and not ep.ip:
            ep.ip = e.net.dst_ip
        if e.net.host and not ep.host:
            ep.host = e.net.host

    endpoints: dict[str, Endpoint] = {}
    for key, ep in runtime.items():
        ep.correlation_class = CorrelationClass.BOTH if key in static_keys else CorrelationClass.DYNAMIC_ONLY
        if ep.correlation_class is CorrelationClass.DYNAMIC_ONLY:
            ep.inconsistency = ("contacted at RUNTIME but never declared in the manifest/code — a "
                                "dynamically-resolved or hidden backend the static view cannot see")
        endpoints[key] = ep
    for key in static_keys - set(runtime):
        endpoints[key] = Endpoint(
            key=key, correlation_class=CorrelationClass.STATIC_ONLY,
            inconsistency=("declared in the manifest/code but NEVER contacted at runtime — a decoy or "
                           "condition-gated endpoint"))
    return endpoints


def _canonical(value: str) -> str:
    v = value.strip().lower()
    for pre in ("https://", "http://", "wss://", "ws://"):
        if v.startswith(pre):
            v = v[len(pre):]
    return v.split("/")[0].split(":")[0]


def _network_events(network: NetworkResult | None) -> list[BehaviorEvent]:
    """Adapt a parsed pcap `NetworkResult` into behavior.v1 net events so a dynamic-run's `raw.pcap` and
    an uploaded PCAP converge on the SAME correlation + scoring path. Flows are the ground truth of who was
    contacted; `had_dns=False` becomes a hostless direct-IP endpoint — exactly the signal the DESTINATION
    line reads. This is what recovers the direct-IP C2 when a packed sample defeats the in-app hooks."""
    if network is None:
        return []
    ip_to_host: dict[str, str] = {}
    for qname, ips in (network.dns_map or {}).items():
        for ip in ips:
            ip_to_host.setdefault(ip, qname)

    events: list[BehaviorEvent] = []
    seq = 900_000
    for f in network.flows:
        host = ip_to_host.get(f.dst_ip) if f.had_dns else None  # direct-IP (no DNS) => host stays None
        events.append(BehaviorEvent(
            seq=seq, ts=f.ts_first or 0.0, source=EventSource.network, category=EventCategory.network,
            api="tcp_flow", summary=f"{host or f.dst_ip}:{f.dst_port}",
            net=NetInfo(host=host, dst_ip=f.dst_ip, dst_port=f.dst_port)))
        seq += 1
    for t in (network.tls or []):
        sni = (t.get("sni") or "").strip() if isinstance(t, dict) else ""
        if sni:
            events.append(BehaviorEvent(
                seq=seq, ts=0.0, source=EventSource.network, category=EventCategory.tls,
                api="tls_client_hello", summary=f"TLS SNI {sni}", net=NetInfo(host=sni, sni=sni)))
            seq += 1
    for h in (network.http or []):
        if not isinstance(h, dict):
            continue
        host = (h.get("host") or "").strip()
        events.append(BehaviorEvent(
            seq=seq, ts=0.0, source=EventSource.network, category=EventCategory.network,
            api="http_request", summary=f"{h.get('method','')} {host}{h.get('uri','')}".strip(),
            net=NetInfo(host=host or None, http=HttpInfo(
                uri=h.get("uri"), method=h.get("method"), user_agent=h.get("user_agent")))))
        seq += 1
    return events


def _net_events(behavior: BehaviorReport | None, network: NetworkResult | None) -> list[BehaviorEvent]:
    """The merged, converged runtime event stream: frida behavior events + pcap-derived net events."""
    return (list(behavior.events) if behavior else []) + _network_events(network)


_FB_PROJECT_RE = re.compile(r"/projects/([a-z0-9][a-z0-9-]+)", re.I)


def _firebase_project(e) -> str | None:
    """Recover the Firebase PROJECT id an event registers with. The HOST is a benign Google endpoint
    (firebaseinstallations.googleapis.com / firestore / <p>.firebaseio.com); the PROJECT in the path or
    subdomain is the app's real backend — attacker-controlled and subpoena-able via Google. That project,
    not the Google host, is the C2/backend lead."""
    if not e.net:
        return None
    host = (e.net.host or "").lower()
    uri = (e.net.http.uri if e.net.http else "") or ""
    if host.endswith(".firebaseio.com"):
        return host[: -len(".firebaseio.com")] or None
    if ("firebase" in host or "firestore" in host or "googleapis.com" in host):
        m = _FB_PROJECT_RE.search(uri)
        if m:
            return m.group(1)
    return None


def _firebase_backend(events) -> str | None:
    for e in events:
        p = _firebase_project(e)
        if p:
            return p
    return None


def _static_flagged(static: StaticResult | None) -> bool:
    """The static side already flags this sample (dangerous permission combos / must-run-dynamically / a
    C2-abusable IOC). Gates the Firebase-backend line so a COOPERATIVE app that merely uses Firebase is never
    flagged — only a sample the static screen already found suspicious gets its Firebase project scored."""
    if not static:
        return False
    if getattr(static, "dangerous_combos", None) or getattr(static, "must_run_dynamically", None):
        return True
    return any(getattr(i, "type", "") in {"telegram_token", "discord_webhook", "firebase"}
               for i in static.iocs)


# --------------------------------------------------------------------- scoring
def score(static: StaticResult | None, behavior: BehaviorReport | None,
          network: NetworkResult | None = None, enrich=None) -> ScoreResult:
    """Deterministic conjunctive scoring over the CONVERGED runtime stream (frida behavior events + pcap
    `NetworkResult`). `enrich` optionally provides bad-ASN/reputation (abstains offline)."""
    with stage("c2_scorer"):
        result = ScoreResult()
        events = _net_events(behavior, network)
        # the app demonstrably egressed to a public IP => it ran; a low FRIDA coverage (e.g. anti-tamper
        # killed the hooks) must not gate a pcap-recovered C2 to INCONCLUSIVE — the wire proves activity.
        net_active = any(e.net and _is_public_ip(e.net.dst_ip) for e in events)
        cov = behavior.run.coverage if behavior else 0.0
        adequate = cov >= COVERAGE_ADEQUATE or net_active
        coverage = Coverage(
            adequate=adequate,
            activities_exercised=behavior.run.activities_exercised if behavior else 0,
            sensitive_apis_reached=behavior.run.sensitive_apis_reached if behavior else 0,
            emulator_detection_fired=behavior.run.emulator_detection_fired if behavior else False,
            note="adequate" if adequate else "low coverage — run did not exercise the app",
        )
        result.coverage = coverage

        if behavior is None and network is None:
            result.overall_priority = InvestigativePriority.INCONCLUSIVE
            return result

        harvested, harvest_ev = _app_harvested_pii(behavior, static) if behavior else (False, [])
        evasion = _detect_then_exit(behavior) if behavior else False
        endpoints = build_endpoints(static, behavior, network)
        flagged = _static_flagged(static)
        # Surface the FULL static<->dynamic inventory (all 3 classes + the inconsistency notes) for the UI
        # correlation matrix — not just the subset that fires a scoring candidate below.
        result.endpoints = sorted(endpoints.values(), key=lambda e: (e.correlation_class.value, e.key))

        # map endpoint-key -> the runtime events that touched it (for per-endpoint payload/destination)
        events_by_ep: dict[str, list] = {}
        for e in events:
            if e.net:
                key = _canonical(e.net.host or e.net.dst_ip or "")
                events_by_ep.setdefault(key, []).append(e)

        for key, ep in endpoints.items():
            if ep.correlation_class == CorrelationClass.STATIC_ONLY:
                continue  # declared-but-never-contacted: not a runtime candidate on its own
            cand = _score_endpoint(ep, events_by_ep.get(key, []), harvested, harvest_ev, enrich, flagged)
            if cand:
                result.candidates.append(cand)

        # evidence-degraded escape hatch: detect-then-exit is one evasion-consistent line -> HIGH
        if evasion and behavior is not None:
            result.candidates.append(_evasion_candidate(behavior))

        result.overall_priority = _overall(result.candidates, coverage, evasion)
        log_event("c2_scorer", "scored", priority=result.overall_priority.value,
                  candidates=len(result.candidates), coverage=round(cov, 2))
        return result


def _score_endpoint(ep: Endpoint, events: list, harvested: bool, harvest_ev: list[str], enrich,
                    flagged: bool = False) -> C2Candidate | None:
    host, ip = ep.host, ep.ip
    signals: list[SignalHit] = []
    lines: set[EvidenceLine] = set()
    binding = Binding.NONE
    service = COMMODITY_CHANNELS.get((host or "").lower())

    # --- Firebase-backend recovery: the app's real (attacker-controlled) Google PROJECT, subpoena-able. The
    # Google host is benign infra; the recovered PROJECT is the C2/backend lead. Scored as a DESTINATION line
    # ONLY when the static screen already flagged the sample (a cooperative Firebase app is never flagged). ---
    fb_project = _firebase_backend(events)
    if fb_project:
        service = "firebase"
        if flagged:
            signals.append(SignalHit(
                name="firebase_backend", line=EvidenceLine.DESTINATION,
                weight=_WEIGHTS["destination"], value=1.0, contribution=_WEIGHTS["destination"],
                evidence=(f"recovered the app's Firebase backend project '{fb_project}' at runtime — an "
                          "attacker-controlled Google project (subpoena-able), not a server the app declares")))
            lines.add(EvidenceLine.DESTINATION)

    # --- DESTINATION line (HOST-level only; brand is never "bad") ---
    dest_reasons = []
    if ip and not host and _is_public_ip(ip):  # direct PUBLIC IP, no DNS -> host-level suspicious
        dest_reasons.append("direct-IP with no DNS")            # (private/emulator IPs excluded — not C2)
        odd_ports = sorted({e.net.dst_port for e in events if e.net and e.net.dst_port}
                           - {80, 443, 53, 5228, 8080, 8443, 123, 853, 993, 995, 465, 587})
        if odd_ports:
            dest_reasons.append(f"non-standard port {odd_ports[0]}")  # C2-typical (not web/system ports)
    if _host_is_tunnel(host):
        dest_reasons.append("tunnel/dyn-DNS host")
    if enrich is not None:
        bad = enrich.bad_asn(ip) if hasattr(enrich, "bad_asn") else None
        if bad:
            dest_reasons.append(f"bad ASN {bad}")
            ep.asn = getattr(bad, "asn", None)
    if dest_reasons and not _host_is_benign(host):
        signals.append(SignalHit(name="suspicious_destination", line=EvidenceLine.DESTINATION,
                                 weight=_WEIGHTS["destination"], value=1.0,
                                 contribution=_WEIGHTS["destination"], evidence="; ".join(dest_reasons)))
        lines.add(EvidenceLine.DESTINATION)

    # --- PAYLOAD line (what data leaves — per this flow) ---
    payload_ev = []
    for e in events:
        uri = (e.net.http.uri if e.net and e.net.http else "") or ""
        if _text_has_pii(e.args.get("body_preview"), e.summary) or _text_has_pii(uri):
            payload_ev.append(e.summary)
        elif service and any(m in uri.lower() for m in EXFIL_URI_MARKERS) and harvested:
            payload_ev.append(f"{service} exfil pattern: {e.summary}")
        if e.net and e.net.decrypted and e.api == "SSL_write":
            binding = Binding.AUTHORITATIVE
    if payload_ev:
        signals.append(SignalHit(name="pii_exfil", line=EvidenceLine.PAYLOAD,
                                 weight=_WEIGHTS["payload"], value=1.0,
                                 contribution=_WEIGHTS["payload"], evidence="; ".join(payload_ev[:2])))
        lines.add(EvidenceLine.PAYLOAD)

    # --- BEHAVIOUR line (app-level, attributed to endpoints that received exfil) ---
    if harvested and EvidenceLine.PAYLOAD in lines:
        signals.append(SignalHit(name="on_device_harvest", line=EvidenceLine.BEHAVIOUR,
                                 weight=_WEIGHTS["behaviour"], value=1.0,
                                 contribution=_WEIGHTS["behaviour"], evidence="; ".join(harvest_ev[:2])))
        lines.add(EvidenceLine.BEHAVIOUR)

    if not lines:
        return None

    score_val = min(100.0, sum(s.contribution for s in signals))
    host_bad = EvidenceLine.DESTINATION in lines
    prio = _priority_from_lines(len(lines), host_bad, binding == Binding.AUTHORITATIVE)

    # Evidence-degraded HIGH: on a statically-flagged sample, a single recovered DESTINATION lead — the
    # attacker's Firebase project OR a direct-IP endpoint the packed code hid from static — is strong enough
    # to surface HIGH rather than bury at MEDIUM; flag evidence_degraded (single-class, not corroborated).
    evidence_degraded = False
    direct_ip_dest = bool(ip and not host and _is_public_ip(ip))
    if (flagged and prio not in (InvestigativePriority.HIGH, InvestigativePriority.CRITICAL)
            and EvidenceLine.DESTINATION in lines and (fb_project or direct_ip_dest)):
        prio = InvestigativePriority.HIGH
        evidence_degraded = True

    why = [s.evidence for s in signals]
    recovered = f"firebase project: {fb_project}" if fb_project else None
    if recovered is None:
        for e in events:
            if e.api == "SSL_write" and e.net:
                recovered = (e.net.host or e.net.dst_ip)
                break

    return C2Candidate(
        endpoint=ep, priority=prio, score=score_val, lines_fired=sorted(lines, key=lambda x: x.value),
        signals=signals, binding=binding, service=service, recovered_endpoint=recovered, why=why,
        evidence_degraded=evidence_degraded,
    )


def _priority_from_lines(n_lines: int, host_bad_destination: bool, authoritative: bool) -> InvestigativePriority:
    if n_lines >= 3 and host_bad_destination and authoritative:
        return InvestigativePriority.CRITICAL
    if n_lines >= 3:
        return InvestigativePriority.HIGH
    if n_lines == 2:
        return InvestigativePriority.HIGH
    return InvestigativePriority.MEDIUM  # single soft line


def _evasion_candidate(behavior: BehaviorReport) -> C2Candidate:
    ep = Endpoint(key="(no C2 recovered)", correlation_class=CorrelationClass.DYNAMIC_ONLY)
    sig = SignalHit(name="detect_then_exit", line=EvidenceLine.BEHAVIOUR, weight=_WEIGHTS["evasion"],
                    value=1.0, contribution=_WEIGHTS["evasion"],
                    evidence="app probed for the sandbox and exited (T1633) — evasion indicator, not automatic malice")
    return C2Candidate(
        endpoint=ep, priority=InvestigativePriority.HIGH, score=_WEIGHTS["evasion"],
        lines_fired=[EvidenceLine.BEHAVIOUR], signals=[sig], binding=Binding.NONE,
        why=[sig.evidence], evidence_degraded=True,
    )


def _overall(cands: list[C2Candidate], coverage: Coverage, evasion: bool) -> InvestigativePriority:
    order = [InvestigativePriority.INCONCLUSIVE, InvestigativePriority.LOW, InvestigativePriority.MEDIUM,
             InvestigativePriority.HIGH, InvestigativePriority.CRITICAL]
    strong = [c for c in cands if c.priority in (InvestigativePriority.HIGH, InvestigativePriority.CRITICAL)]
    if strong:
        return max((c.priority for c in strong), key=order.index)

    # No strong finding. Coverage gate: a low-coverage run is INCONCLUSIVE, never LOW/clean.
    if not coverage.adequate and not evasion:
        return InvestigativePriority.INCONCLUSIVE
    if not cands:
        return InvestigativePriority.LOW
    return max((c.priority for c in cands), key=order.index)

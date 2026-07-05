"""PCAP / network analysis — deterministic packet facts from a `raw.pcap`.

Consumes a capture produced by the dynamic run **or** uploaded by an examiner and turns it into a
`NetworkResult`: DNS resolutions (+ `dns_map`), TLS `ClientHello` SNI, plaintext HTTP
host/uri/method/user-agent, TCP 5-tuple flows, and a per-destination beaconing summary. Pure
scapy + timing math — **no AI, no LLM** — so every field is reproducible and explainable to an
examiner. This module surfaces facts; the deterministic scorer (`c2_scorer.py`) decides meaning.

Honesty boundaries (encoded here, not merely documented):
  * **PCAP upload is an INGEST fallback only.** It recovers *attempted* contact (DNS / SNI /
    direct-IP / plaintext HTTP) but CANNOT produce the live-decryption differentiator — that needs
    the native `SSL_write` hook in the dynamic engine. This module never asserts it decrypted TLS.
  * **Beaconing is "computed when present," never a hero signal.** A destination needs >=4
    connections before periodicity is judged; below that it is `periodicity_inconclusive`, and a
    single contact is not reported as a beacon at all.
  * `had_dns=False` (direct-IP with no preceding DNS answer in this capture) is recorded as a
    host-level *fact* for the DESTINATION line — surfaced here, weighed elsewhere.
"""
from __future__ import annotations

import statistics
from collections.abc import Iterable
from pathlib import Path

from scapy.all import DNS, DNSRR, IP, TCP, IPv6, rdpcap

from app.schemas import Beacon, Flow, NetworkResult
from app.tracing import log_event, stage

# --- TLS / HTTP wire constants ---------------------------------------------
_TLS_HANDSHAKE = 0x16
_TLS_CLIENT_HELLO = 0x01
_EXT_SERVER_NAME = 0x0000
_SNI_HOST_NAME = 0x00
_HTTP_METHODS = (b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE", b"CONNECT")

# --- DNS record types we resolve into IPs ----------------------------------
_DNS_A = 1
_DNS_AAAA = 28

# --- TCP flag bits ---------------------------------------------------------
_TCP_SYN = 0x02
_TCP_ACK = 0x10

# --- beaconing thresholds --------------------------------------------------
_BEACON_MIN_SAMPLES = 4      # >=4 connections before periodicity is judged
_METRONOMIC_JITTER = 0.10    # stdev/mean below this reads as metronomic


# ============================================================= public API ==
def parse_pcap(pcap_path: str | Path) -> NetworkResult:
    """Read a pcap file from disk and analyse it (the ingest + dynamic-run entrypoint)."""
    with stage("pcap_engine", source=str(pcap_path)):
        packets = rdpcap(str(pcap_path))
        return _finish(_build(packets))


def analyze_packets(packets: Iterable, source: str = "in-memory") -> NetworkResult:
    """Analyse an already-loaded scapy packet sequence (no disk I/O)."""
    with stage("pcap_engine", source=source):
        return _finish(_build(packets))


def _finish(result: NetworkResult) -> NetworkResult:
    log_event("pcap_engine", "parsed", dns=len(result.dns), tls=len(result.tls),
              http=len(result.http), flows=len(result.flows), beacons=len(result.beacons))
    return result



# ============================================================= core parse ==
def _build(packets: Iterable) -> NetworkResult:
    dns_map: dict[str, list[str]] = {}
    dns_order: list[str] = []
    resolved_ips: set[str] = set()
    tls: list[dict] = []
    http: list[dict] = []
    conns: dict[tuple, dict] = {}

    for pkt in packets:
        ip_layer = _ip_layer(pkt)
        if ip_layer is None:
            continue

        if pkt.haslayer(DNS):
            _consume_dns(pkt[DNS], dns_map, dns_order, resolved_ips)
            continue  # DNS is infrastructure, not a flow

        if not pkt.haslayer(TCP):
            continue
        tcp = pkt[TCP]
        src = (ip_layer.src, int(tcp.sport))
        dst = (ip_layer.dst, int(tcp.dport))
        payload = bytes(tcp.payload)

        if payload:
            sni = _extract_sni(payload)
            if sni:
                tls.append({"sni": sni, "cert_cn": None, "issuer": None})
            else:
                req = _parse_http(payload)
                if req:
                    http.append(req)

        flags = int(tcp.flags)
        conn = conns.get(tuple(sorted((src, dst))))
        if conn is None:
            conn = {"pkts": [], "syn_client": None}
            conns[tuple(sorted((src, dst)))] = conn
        conn["pkts"].append((_pkt_time(pkt), src, len(payload)))
        if flags & _TCP_SYN and not flags & _TCP_ACK and conn["syn_client"] is None:
            conn["syn_client"] = src  # the pure SYN sender is authoritatively the client

    flows, beacon_samples = _build_flows(conns, resolved_ips)
    beacons = _build_beacons(beacon_samples)
    dns = [{"qname": q, "answers": dns_map[q]} for q in dns_order]
    return NetworkResult(dns=dns, tls=tls, http=http, flows=flows, beacons=beacons, dns_map=dns_map)


# ============================================================= flows =======
def _build_flows(conns: dict[tuple, dict], resolved_ips: set[str]) -> tuple[list[Flow], dict[tuple, list[float]]]:
    """Aggregate connections into (client_ip, server_ip, server_port) flows + per-dst beacon samples."""
    flows: dict[tuple, Flow] = {}
    beacon_samples: dict[tuple, list[float]] = {}

    for (ep_a, ep_b), conn in conns.items():
        client = conn["syn_client"] or _guess_client(ep_a, ep_b, conn["pkts"])
        server = ep_b if client == ep_a else ep_a
        server_ip, server_port = server

        fkey = (client[0], server_ip, server_port)
        flow = flows.get(fkey)
        if flow is None:
            flow = Flow(src_ip=client[0], dst_ip=server_ip, dst_port=server_port, proto="tcp")
            flows[fkey] = flow

        for ts, pkt_src, plen in conn["pkts"]:
            flow.packets += 1
            if pkt_src == client:
                flow.bytes_out += plen
            else:
                flow.bytes_in += plen
            flow.ts_first = ts if flow.ts_first is None else min(flow.ts_first, ts)
            flow.ts_last = ts if flow.ts_last is None else max(flow.ts_last, ts)

        # one connection = one beacon sample (its earliest packet = the outreach moment)
        beacon_samples.setdefault(server, []).append(min(p[0] for p in conn["pkts"]))

    for flow in flows.values():
        flow.had_dns = flow.dst_ip in resolved_ips  # False => direct-IP, no DNS answer seen

    ordered = sorted(flows.values(), key=lambda f: (f.dst_ip, f.dst_port, f.src_ip))
    return ordered, beacon_samples


def _guess_client(ep_a: tuple, ep_b: tuple, pkts: list) -> tuple:
    """No SYN observed: the ephemeral (higher) port is almost always the connecting client."""
    if ep_a[1] != ep_b[1]:
        return ep_a if ep_a[1] > ep_b[1] else ep_b
    return pkts[0][1]  # tie-break: first packet's source endpoint


# ============================================================= beacons =====
def _build_beacons(beacon_samples: dict[tuple, list[float]]) -> list[Beacon]:
    beacons: list[Beacon] = []
    for (dst_ip, dst_port), samples in sorted(beacon_samples.items()):
        if len(samples) < 2:
            continue  # a single contact is not a beacon
        samples = sorted(samples)
        deltas = [samples[i + 1] - samples[i] for i in range(len(samples) - 1)]
        mean = sum(deltas) / len(deltas)
        beacon = Beacon(dst_ip=dst_ip, dst_port=dst_port, count=len(samples),
                        interval_mean_s=round(mean, 3))
        if len(samples) >= _BEACON_MIN_SAMPLES and mean > 0:
            jitter = statistics.stdev(deltas) / mean
            beacon.jitter = round(jitter, 4)
            beacon.regular = jitter < _METRONOMIC_JITTER
        else:
            # too few samples (or a degenerate zero-interval burst) to call periodicity
            beacon.periodicity_inconclusive = True
        beacons.append(beacon)
    return beacons


# ============================================================= DNS =========
def _consume_dns(dns, dns_map: dict[str, list[str]], dns_order: list[str], resolved_ips: set[str]) -> None:
    qname = _first_qname(dns)
    if not qname:
        return
    if qname not in dns_map:
        dns_map[qname] = []
        dns_order.append(qname)
    for rr in _iter_rr(getattr(dns, "an", None)):
        if getattr(rr, "type", None) in (_DNS_A, _DNS_AAAA):
            ip = rr.rdata.decode() if isinstance(rr.rdata, bytes) else str(rr.rdata)
            if ip:
                resolved_ips.add(ip)
                if ip not in dns_map[qname]:
                    dns_map[qname].append(ip)


def _first_qname(dns) -> str | None:
    qd = getattr(dns, "qd", None)
    if qd is None:
        return None
    if isinstance(qd, list):
        if not qd:
            return None
        qd = qd[0]
    name = getattr(qd, "qname", None)
    return _dns_name(name) if name is not None else None


def _iter_rr(rr):
    """Yield every DNSRR: scapy wraps answers in a list, but extra records chain via `.payload`."""
    if rr is None:
        return
    items = list(rr) if isinstance(rr, list) else [rr]
    for item in items:
        cur = item
        while isinstance(cur, DNSRR):
            yield cur
            cur = cur.payload


def _dns_name(name) -> str:
    if isinstance(name, bytes):
        name = name.decode("ascii", "ignore")
    return name.rstrip(".").lower()


# ============================================================= TLS SNI =====
def _extract_sni(payload: bytes) -> str | None:
    """Hand-parse a TLS `ClientHello` for the SNI host_name (bounds-checked, best-effort)."""
    if len(payload) < 6 or payload[0] != _TLS_HANDSHAKE or payload[5] != _TLS_CLIENT_HELLO:
        return None
    try:
        idx = 9                                                   # record header (5) + handshake header (4)
        idx += 2 + 32                                             # client_version + random
        idx += 1 + payload[idx]                                   # session_id
        idx += 2 + int.from_bytes(payload[idx:idx + 2], "big")    # cipher suites
        idx += 1 + payload[idx]                                   # compression methods
        ext_total = int.from_bytes(payload[idx:idx + 2], "big")
        idx += 2
        end = min(idx + ext_total, len(payload))
        while idx + 4 <= end:
            etype = int.from_bytes(payload[idx:idx + 2], "big")
            elen = int.from_bytes(payload[idx + 2:idx + 4], "big")
            idx += 4
            if etype == _EXT_SERVER_NAME:
                p = idx + 2                                       # skip server_name_list length
                if payload[p] == _SNI_HOST_NAME:
                    nlen = int.from_bytes(payload[p + 1:p + 3], "big")
                    host = payload[p + 3:p + 3 + nlen].decode("utf-8", "ignore")
                    return host or None
            idx += elen
    except (IndexError, ValueError):
        return None
    return None


# ============================================================= HTTP ========
def _parse_http(payload: bytes) -> dict | None:
    """Parse a plaintext HTTP/1.x request line + Host/User-Agent headers."""
    nl = payload.find(b"\r\n")
    if nl < 1:
        return None
    parts = payload[:nl].split(b" ")
    if len(parts) < 3 or parts[0] not in _HTTP_METHODS or not parts[2].startswith(b"HTTP/"):
        return None
    host = user_agent = None
    for line in payload[nl + 2:].split(b"\r\n"):
        if not line:
            break  # blank line ends the header block
        name, sep, value = line.partition(b":")
        if not sep:
            continue
        key = name.strip().lower()
        if key == b"host":
            host = value.strip().decode("ascii", "ignore")
        elif key == b"user-agent":
            user_agent = value.strip().decode("utf-8", "ignore")
    return {
        "host": host,
        "uri": parts[1].decode("ascii", "ignore"),
        "method": parts[0].decode(),
        "user_agent": user_agent,
    }


# ============================================================= internals ===
def _ip_layer(pkt):
    if pkt.haslayer(IP):
        return pkt[IP]
    if pkt.haslayer(IPv6):
        return pkt[IPv6]
    return None


def _pkt_time(pkt) -> float:
    t = getattr(pkt, "time", None)
    return float(t) if t is not None else 0.0

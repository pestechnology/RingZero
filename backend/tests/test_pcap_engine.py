"""PCAP engine tests: build a tiny in-memory capture and assert deterministic network facts.

Covers the four extraction paths (DNS+dns_map, TLS ClientHello SNI, plaintext HTTP, 5-tuple
flows with had_dns) plus the beaconing math the plan calls for: >=4 evenly-spaced connections to
one (dst_ip, dst_port) => a *regular* beacon with jitter < 0.10; fewer contacts stay inconclusive.
"""
from __future__ import annotations

import struct
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Raw, wrpcap

from app.pipeline.pcap_engine import analyze_packets, parse_pcap
from app.schemas import Beacon, NetworkResult

CLIENT = "10.0.0.5"
RESOLVER = "8.8.8.8"
RESOLVED_HOST = "cdn.example.com"
RESOLVED_IP = "93.184.216.34"      # appears in a DNS answer -> flow.had_dns is True
DIRECT_IP = "203.0.113.10"         # never resolved via DNS  -> flow.had_dns is False
BEACON_IP = "198.51.100.5"
BEACON_PORT = 8443
BEACON_INTERVAL = 30.0


def _client_hello(host: str) -> bytes:
    """Assemble a minimal, RFC-shaped TLS ClientHello record carrying `host` as SNI."""
    host_b = host.encode()
    name = b"\x00" + struct.pack(">H", len(host_b)) + host_b            # host_name entry
    sni_list = struct.pack(">H", len(name)) + name
    sni_ext = b"\x00\x00" + struct.pack(">H", len(sni_list)) + sni_list  # extension type 0 + data
    body = (
        b"\x03\x03" + b"\x00" * 32 + b"\x00"                            # version, random, session id
        + struct.pack(">H", 2) + b"\x00\x2f"                            # cipher suites
        + b"\x01\x00"                                                   # compression methods
        + struct.pack(">H", len(sni_ext)) + sni_ext                     # extensions block
    )
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body       # ClientHello + 3-byte length
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _build_capture() -> list:
    pkts: list = []

    def add(pkt, t: float):
        pkt.time = t
        pkts.append(pkt)

    # 1) DNS query + response resolving RESOLVED_HOST -> RESOLVED_IP
    add(IP(src=CLIENT, dst=RESOLVER) / UDP(sport=40000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=RESOLVED_HOST)), 1000.0)
    add(IP(src=RESOLVER, dst=CLIENT) / UDP(sport=53, dport=40000)
        / DNS(qr=1, qd=DNSQR(qname=RESOLVED_HOST),
              an=DNSRR(rrname=RESOLVED_HOST, type="A", rdata=RESOLVED_IP)), 1000.1)

    # 2) TLS flow to the resolved IP (had_dns=True): client SYN, then a ClientHello carrying SNI
    add(IP(src=CLIENT, dst=RESOLVED_IP) / TCP(sport=44001, dport=443, flags="S"), 1000.2)
    add(IP(src=CLIENT, dst=RESOLVED_IP) / TCP(sport=44001, dport=443, flags="PA")
        / Raw(load=_client_hello(RESOLVED_HOST)), 1000.3)

    # 3) Plaintext HTTP flow to a DIRECT IP (had_dns=False): client SYN, then a GET
    http_req = (b"GET /gate.php?id=42 HTTP/1.1\r\nHost: gate.exfil.test\r\n"
                b"User-Agent: Dalvik/2.1.0 (Linux; Android 11)\r\n\r\n")
    add(IP(src=CLIENT, dst=DIRECT_IP) / TCP(sport=44002, dport=80, flags="S"), 1000.4)
    add(IP(src=CLIENT, dst=DIRECT_IP) / TCP(sport=44002, dport=80, flags="PA")
        / Raw(load=http_req), 1000.5)

    # 4) Five evenly-spaced beacons (a new connection each) to one direct (ip, port)
    for i in range(5):
        add(IP(src=CLIENT, dst=BEACON_IP) / TCP(sport=45001 + i, dport=BEACON_PORT, flags="PA")
            / Raw(load=b"beacon"), 2000.0 + i * BEACON_INTERVAL)

    return pkts


def test_parse_extracts_dns_tls_http_flows_and_a_regular_beacon():
    result = analyze_packets(_build_capture())
    assert isinstance(result, NetworkResult)

    # --- DNS + dns_map ---
    assert result.dns_map == {RESOLVED_HOST: [RESOLVED_IP]}
    assert any(d["qname"] == RESOLVED_HOST and RESOLVED_IP in d["answers"] for d in result.dns)

    # --- TLS ClientHello SNI ---
    assert any(t["sni"] == RESOLVED_HOST for t in result.tls)

    # --- plaintext HTTP host/uri/method/user-agent ---
    assert len(result.http) == 1
    http = result.http[0]
    assert http["method"] == "GET"
    assert http["uri"].startswith("/gate.php")
    assert http["host"] == "gate.exfil.test"
    assert http["user_agent"].startswith("Dalvik/2.1.0")

    # --- flows: resolved => had_dns True; direct-IP => had_dns False ---
    by_dst = {f.dst_ip: f for f in result.flows}
    assert by_dst[RESOLVED_IP].had_dns is True
    assert by_dst[DIRECT_IP].had_dns is False
    assert by_dst[BEACON_IP].had_dns is False
    assert by_dst[BEACON_IP].dst_port == BEACON_PORT
    assert by_dst[RESOLVED_IP].src_ip == CLIENT
    # the five separate beacon connections collapse into one (dst_ip, dst_port) flow
    assert by_dst[BEACON_IP].packets == 5

    # --- beacon: five evenly-spaced connections => regular, low jitter, not inconclusive ---
    beacons = {(b.dst_ip, b.dst_port): b for b in result.beacons}
    assert (BEACON_IP, BEACON_PORT) in beacons
    beacon = beacons[(BEACON_IP, BEACON_PORT)]
    assert isinstance(beacon, Beacon)
    assert beacon.count == 5
    assert beacon.regular is True
    assert beacon.periodicity_inconclusive is False
    assert beacon.jitter is not None and beacon.jitter < 0.10
    assert abs(beacon.interval_mean_s - BEACON_INTERVAL) < 1e-6

    # single-contact destinations are NOT reported as beacons
    assert (DIRECT_IP, 80) not in beacons
    assert (RESOLVED_IP, 443) not in beacons

    # the whole result round-trips through its frozen schema
    assert NetworkResult.model_validate(result.model_dump()) == result


def test_fewer_than_four_contacts_is_periodicity_inconclusive():
    pkts = []
    for i in range(3):  # only three connections -> cannot judge periodicity
        p = IP(src=CLIENT, dst=BEACON_IP) / TCP(sport=46001 + i, dport=9000, flags="PA") / Raw(load=b"x")
        p.time = 500.0 + i * 60.0
        pkts.append(p)
    result = analyze_packets(pkts)
    beacon = next(b for b in result.beacons if b.dst_ip == BEACON_IP)
    assert beacon.count == 3
    assert beacon.periodicity_inconclusive is True
    assert beacon.regular is False
    assert beacon.jitter is None


def test_parse_pcap_reads_the_same_facts_from_disk(tmp_path):
    pcap = tmp_path / "capture.pcap"
    wrpcap(str(pcap), _build_capture())
    result = parse_pcap(pcap)
    assert result.dns_map.get(RESOLVED_HOST) == [RESOLVED_IP]
    beacon = next(b for b in result.beacons if b.dst_ip == BEACON_IP)
    assert beacon.count == 5 and beacon.regular is True


def test_flow_direction_is_client_to_server():
    result = analyze_packets(_build_capture())
    http_flow = next(f for f in result.flows if f.dst_ip == DIRECT_IP)
    # client SYN + GET went OUT; nothing came back in this synthetic capture
    assert http_flow.bytes_out > 0
    assert http_flow.bytes_in == 0
    assert http_flow.proto == "tcp"


def test_module_is_deterministic_no_ai_no_repealed_label():
    # The parser must be pure code (the reproducibility/defensibility argument) and must never
    # emit the repealed evidence-section label on any artefact.
    import app.pipeline.pcap_engine as m

    src = Path(m.__file__).read_text()
    for forbidden in ("import openai", "from openai", "chat.completions", "app.ai", "anthropic"):
        assert forbidden not in src, f"network parsing must not use AI — found {forbidden!r}"
    assert "65B" not in src

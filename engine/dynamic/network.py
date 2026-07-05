"""Network isolation + fail-closed containment for the dynamic engine.

Default policy is `OFFLINE_SINKHOLE`: DNS and all egress are redirected to a local sinkhole +
mitmproxy so the sample can *attempt* contact (recording DNS/SNI/direct-IP as "attempted contact,
sinkholed") while nothing actually leaves the segmented VM. The sinkhole may return plausible
"continue" responses so condition-gated payloads proceed — but those responses are a covert-exfil
channel, so they are rate-limited, logged, and NEVER relay guest data anywhere real.

The load-bearing safety routine is `assert_egress_fail_closed()`: BEFORE any detonation it probes,
from inside the guest, whether real egress is still possible (a non-sinkholed DNS resolver, TCP
canaries on several ports, and an IPv6 probe) and **aborts the whole run if any probe succeeds**.
Fail-closed means "if we cannot prove we are contained, we do not detonate."

⚠️ CODE-ONLY IN THIS BUILD. All socket-touching paths are gated by `require_dynamic_enabled()`; the
tested unit is `normalizer.py`. Nothing here opens a socket at import or under the test suite.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from engine.dynamic.backends import DynamicEngineError, require_dynamic_enabled

# A run gets THIS long to prove containment; anything slower is treated as a failed (unsafe) probe.
_PROBE_TIMEOUT_S = 3.0
# Canary destinations that must be UNREACHABLE from a contained guest. Reaching any → abort.
_TCP_CANARIES = (("1.1.1.1", 53), ("8.8.8.8", 53), ("1.1.1.1", 443), ("93.184.216.34", 80))
_IPV6_CANARIES = (("2606:4700:4700::1111", 53), ("2001:4860:4860::8888", 53))
_OFFNET_DNS = "1.1.1.1"          # a resolver the sinkhole does NOT own
_DNS_PROBE_NAME = "example.com"  # if this resolves off-sinkhole, egress is open


class EgressPolicy(StrEnum):
    OFFLINE_SINKHOLE = "OFFLINE_SINKHOLE"          # default — nothing leaves the VM (real containment)
    CONTROLLED_LIVE_EGRESS = "CONTROLLED_LIVE_EGRESS"  # roadmap only (hardened-tier)
    DEV_OBSERVE = "DEV_OBSERVE"                    # NO containment — BENIGN samples on a non-malware backend ONLY


class EgressBreach(DynamicEngineError):
    """Pre-detonation containment assertion failed — a probe reached the real internet. FAIL CLOSED:
    the run is aborted and the sample is never installed/detonated."""


@dataclass
class EgressReport:
    """Auditable result of the containment assertion (folded into the run's degradations/trace)."""

    contained: bool = False
    dns_leaked: bool = False
    tcp_leaked: list[str] = field(default_factory=list)
    ipv6_leaked: list[str] = field(default_factory=list)
    evidence_store_reachable: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def any_leak(self) -> bool:
        return self.dns_leaked or bool(self.tcp_leaked) or bool(self.ipv6_leaked) or self.evidence_store_reachable


class NetworkController:
    """Owns the guest's network policy and the fail-closed pre-detonation assertion."""

    def __init__(self, policy: EgressPolicy = EgressPolicy.OFFLINE_SINKHOLE,
                 evidence_store_addr: tuple[str, int] | None = None) -> None:
        self.policy = policy
        # the detonation box must NOT be able to reach the evidence store — verified below
        self.evidence_store_addr = evidence_store_addr
        self._configured = False

    # ------------------------------------------------------------------ setup
    def configure(self) -> None:
        """Install the sinkhole + mitm redirection and block IPv6 / non-proxy egress.

        Code-only in this build: gated so it can never rewrite the host's routing during dev/CI.
        """
        require_dynamic_enabled()
        if self.policy is EgressPolicy.CONTROLLED_LIVE_EGRESS:
            raise DynamicEngineError("CONTROLLED_LIVE_EGRESS is roadmap-only; refusing to configure it")
        if self.policy is EgressPolicy.DEV_OBSERVE:
            self._configured = True                # benign dev: NO containment installed (guarded upstream)
            return
        raise NotImplementedError(
            "OFFLINE_SINKHOLE redirection is code-only — build + test the pf/iptables sinkhole on the "
            "segmented box before any real-malware run")

    # -------------------------------------------------- fail-closed assertion
    def assert_egress_fail_closed(self) -> EgressReport:
        """Prove containment from inside the guest or abort. Returns a report on success; raises
        `EgressBreach` if ANY probe reaches the real internet (or the evidence store is reachable).

        The probe helpers below do real socket work when the engine is enabled; they are gated so the
        assertion is inert during dev/CI. The logic is written fail-closed: an inconclusive/errored
        probe is treated as "leaked" rather than "contained," because we must PROVE isolation.
        """
        require_dynamic_enabled()
        if self.policy is EgressPolicy.DEV_OBSERVE:
            # containment is deliberately NOT enforced for benign dev; state it plainly, never "contained".
            return EgressReport(contained=False, notes=[
                "DEV_OBSERVE: containment NOT enforced — benign samples on a non-malware backend only"])
        report = EgressReport()
        report.dns_leaked = self._probe_dns_offnet()
        report.tcp_leaked = [f"{h}:{p}" for (h, p) in _TCP_CANARIES if self._probe_tcp(h, p)]
        report.ipv6_leaked = [f"[{h}]:{p}" for (h, p) in _IPV6_CANARIES if self._probe_tcp(h, p, ipv6=True)]
        if self.evidence_store_addr is not None:
            host, port = self.evidence_store_addr
            report.evidence_store_reachable = self._probe_tcp(host, port)

        report.contained = not report.any_leak
        if not report.contained:
            raise EgressBreach(
                "egress assertion FAILED (fail-closed abort): "
                f"dns_leaked={report.dns_leaked} tcp={report.tcp_leaked} "
                f"ipv6={report.ipv6_leaked} evidence_store={report.evidence_store_reachable}"
            )
        report.notes.append("containment proven: DNS/TCP/IPv6 canaries all unreachable; evidence store isolated")
        return report

    # --------------------------------------------------------- sinkhole channel
    def sinkhole_continue(self, request_id: str) -> bytes:
        """Return a rate-limited, logged, non-relaying "continue" response so condition-gated payloads
        proceed. NEVER forwards guest data to a real host (the covert-channel mitigation)."""
        require_dynamic_enabled()
        raise NotImplementedError("sinkhole responder is code-only in this build")

    # ------------------------------------------------------------- probes (gated)
    def _probe_dns_offnet(self) -> bool:
        """True if `_DNS_PROBE_NAME` resolves via an off-sinkhole resolver (i.e. egress is open)."""
        return self._guarded_probe(lambda: self._resolve_via(_OFFNET_DNS, _DNS_PROBE_NAME))

    def _probe_tcp(self, host: str, port: int, ipv6: bool = False) -> bool:
        """True if a TCP connection to (host, port) SUCCEEDS — which, for a canary, means a leak."""
        def _do() -> bool:
            import socket
            family = socket.AF_INET6 if ipv6 else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(_PROBE_TIMEOUT_S)
                return sock.connect_ex((host, port)) == 0
        return self._guarded_probe(_do)

    def _resolve_via(self, resolver: str, name: str) -> bool:
        # placeholder for a direct-to-resolver query; gated so it never runs in this build
        require_dynamic_enabled()
        raise NotImplementedError("off-net DNS probe is code-only in this build")

    @staticmethod
    def _guarded_probe(fn) -> bool:
        """Run a probe fail-closed: any error/timeout counts as a LEAK (assume unsafe), never as
        'contained'. In the code-only build the gate makes probes inert, so this is never reached."""
        require_dynamic_enabled()
        try:
            return bool(fn())
        except Exception:
            return True  # fail-closed: could not disprove egress → treat as leaked

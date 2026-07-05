"""THE CONTRACT. Every pipeline stage produces/consumes these types.

Frozen as `behavior.v1` for the dynamic-engine boundary so the deterministic pipeline can be
built and tested against fixtures independently of the (deferred) live emulator.

Honesty invariants encoded here:
  - Priority includes INCONCLUSIVE (dormant/low-coverage) — never silently "clean"/LOW.
  - A C2 score is a triage priority + an explainable per-signal breakdown, never a "verdict".
  - Correlation destination-suspicion is host-level, not brand-level (see scorer).
"""
from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field

SCHEMA_VERSION = "behavior.v1"


# =============================================================== enums =====
class InvestigativePriority(StrEnum):
    INCONCLUSIVE = "INCONCLUSIVE"   # dormant / low-coverage — NOT "clean"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class CorrelationClass(StrEnum):
    BOTH = "BOTH"                   # in code AND attempted at runtime
    STATIC_ONLY = "STATIC_ONLY"    # declared, never attempted (dormant/decoy)
    DYNAMIC_ONLY = "DYNAMIC_ONLY"  # attempted, not in code (weak alone)


class EvidenceLine(StrEnum):
    DESTINATION = "DESTINATION"     # where it connects (host-level badness)
    PAYLOAD = "PAYLOAD"            # what data leaves
    BEHAVIOUR = "BEHAVIOUR"        # how it acts on-device


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Binding(StrEnum):
    AUTHORITATIVE = "authoritative"  # SSL_write bound pid/fd/dst/plaintext together
    APPROXIMATE = "approximate"      # stitched by packet timing (weaker)
    NONE = "none"


class EventCategory(StrEnum):
    network = "network"
    dns = "dns"
    tls = "tls"
    tls_keylog = "tls_keylog"       # recovered TLS secret (bssl::ssl_log_secret) — offline-decryptable key material
    sms_send = "sms_send"
    device_id = "device_id"
    provider_read = "provider_read"
    code_load = "code_load"
    crypto = "crypto"
    file_write = "file_write"
    process = "process"
    recon = "recon"
    permission = "permission"
    stimulus = "stimulus"
    lifecycle = "lifecycle"
    crash = "crash"


class EventSource(StrEnum):
    frida = "frida"
    logcat = "logcat"
    network = "network"
    stimulus = "stimulus"
    lifecycle = "lifecycle"


# ============================================================== static =====
class IOC(BaseModel):
    type: str                       # domain|ipv4|ipv6|url|email|phone|wallet_btc|telegram_token|discord_webhook|firebase|jwt|apikey|base64
    value: str
    provenance: str                 # where found: dex class/method, asset path, resource id, manifest, so:<lib>
    decoded_from: str | None = None  # if peeled out of a base64/encoding layer


class SigningCert(BaseModel):
    subject: str = ""
    issuer: str = ""
    serial: str = ""
    sha256: str = ""                # public-key/cert fingerprint (family pivot)
    not_before: str | None = None
    not_after: str | None = None
    scheme: str = ""                # v1/v2/v3
    is_debug: bool = False          # CN=Android Debug
    is_self_signed: bool = False    # informational only — ALL android apps are self-signed
    brand_mismatch: bool | None = None


class Permission(BaseModel):
    name: str
    severity: Severity = Severity.LOW
    category: str = "other"


class Component(BaseModel):
    kind: str                       # activity|service|receiver|provider
    name: str
    exported: bool = False
    permission: str | None = None
    intent_filters: list[str] = Field(default_factory=list)


class StaticResult(BaseModel):
    package: str = ""
    app_label: str | None = None
    version_name: str | None = None
    version_code: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    cert: SigningCert = Field(default_factory=SigningCert)
    permissions: list[Permission] = Field(default_factory=list)
    dangerous_combos: list[str] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    iocs: list[IOC] = Field(default_factory=list)
    yara_hits: list[str] = Field(default_factory=list)
    packer_score: int = 0                       # 0..100 obfuscation heuristic
    packer_names: list[str] = Field(default_factory=list)
    encrypted_payloads: list[str] = Field(default_factory=list)    # high-entropy staged blobs (stage-2; unpack via Ghidra/dynamic)
    dynamic_load_signals: list[str] = Field(default_factory=list)  # DexClassLoader/reflection
    suspicious_apis: list[str] = Field(default_factory=list)   # notable API capabilities (sa2.0)
    anti_analysis: list[str] = Field(default_factory=list)     # evasion indicators, T1633-adjacent (sa2.0)
    entropy: float | None = None                # max byte-entropy across dex/so/assets (sa2.0)
    static_extraction_yield: int = 0            # count of usable plaintext IOCs
    native_abis: list[str] = Field(default_factory=list)
    abi_supported: bool | None = None           # matches sandbox ABI? None=no native libs
    must_run_dynamically: bool = False          # packed/blind/loads-at-runtime
    notes: list[str] = Field(default_factory=list)
    ai_summary: str | None = None               # generated plain-English summary for investigators


# ========================================================== behavior.v1 ====
class HttpInfo(BaseModel):
    method: str | None = None
    status: int | None = None
    uri: str | None = None
    user_agent: str | None = None
    req_len: int | None = None
    resp_len: int | None = None


class NetInfo(BaseModel):
    host: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    sni: str | None = None
    decrypted: bool = False
    http: HttpInfo | None = None


class BehaviorEvent(BaseModel):
    seq: int
    ts: float                       # host clock at receipt
    rel_ts: float | None = None     # seconds since app resume (APPROXIMATE)
    source: EventSource
    category: EventCategory
    api: str = ""
    summary: str = ""
    args: dict = Field(default_factory=dict)
    net: NetInfo | None = None
    attack_hint: list[str] = Field(default_factory=list)
    severity_hint: str | None = None
    pid: int | None = None
    evidence_ref: str | None = None


class RunMeta(BaseModel):
    started_at: str | None = None
    backend: str = "native_hvf"
    api_level: int | None = None
    abi: str | None = None
    egress_policy: str = "OFFLINE_SINKHOLE"
    analysis_window_sec: int = 120
    coverage: float = 0.0           # 0..1 how much of the app we exercised
    dynamic_confidence: float = 0.0
    activities_exercised: int = 0
    sensitive_apis_reached: int = 0
    emulator_detection_fired: bool = False
    degradations: list[str] = Field(default_factory=list)  # distinguishes tool-FAILURE vs malware-DORMANCY


class BehaviorArtifacts(BaseModel):
    pcap: str | None = None
    http_flows: str | None = None
    mitm_flows: str | None = None
    logcat: str | None = None
    screenshots: list[str] = Field(default_factory=list)
    dumps: list[str] = Field(default_factory=list)


class BehaviorReport(BaseModel):
    """The dynamic engine's normalized output — the frozen v1 contract."""
    schema_version: str = SCHEMA_VERSION
    sample_id: str
    package: str = ""
    run: RunMeta = Field(default_factory=RunMeta)
    events: list[BehaviorEvent] = Field(default_factory=list)
    artifacts: BehaviorArtifacts = Field(default_factory=BehaviorArtifacts)


# ============================================================= network =====
class Beacon(BaseModel):
    dst_ip: str
    dst_port: int
    count: int
    interval_mean_s: float | None = None
    jitter: float | None = None     # stdev/mean; <0.10 metronomic
    regular: bool = False
    periodicity_inconclusive: bool = False  # <4 samples


class Flow(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str = "tcp"
    packets: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    ts_first: float | None = None
    ts_last: float | None = None
    had_dns: bool = True            # False = direct-IP, no DNS


class NetworkResult(BaseModel):
    dns: list[dict] = Field(default_factory=list)     # {qname, answers[]}
    tls: list[dict] = Field(default_factory=list)     # {sni, cert_cn, issuer}
    http: list[dict] = Field(default_factory=list)    # {host, uri, method, user_agent}
    flows: list[Flow] = Field(default_factory=list)
    beacons: list[Beacon] = Field(default_factory=list)
    dns_map: dict[str, list[str]] = Field(default_factory=dict)  # domain -> resolved IPs


# ===================================================== correlation/score ===
class SignalHit(BaseModel):
    name: str
    line: EvidenceLine
    value: float = 1.0              # 0..1 strength
    weight: float = 0.0
    contribution: float = 0.0       # weight*value after caps
    capped: bool = False
    evidence: str = ""


class Endpoint(BaseModel):
    key: str                        # canonical host or ip
    host: str | None = None
    ip: str | None = None
    correlation_class: CorrelationClass = CorrelationClass.DYNAMIC_ONLY
    resolved_ips: list[str] = Field(default_factory=list)
    asn: int | None = None
    asn_org: str | None = None
    country: str | None = None
    inconsistency: str | None = None  # e.g. "hardcoded X never used; runtime went to Y"


class C2Candidate(BaseModel):
    endpoint: Endpoint
    priority: InvestigativePriority = InvestigativePriority.LOW
    score: float = 0.0
    lines_fired: list[EvidenceLine] = Field(default_factory=list)
    signals: list[SignalHit] = Field(default_factory=list)
    binding: Binding = Binding.NONE
    service: str | None = None       # telegram|discord|firebase|... (channel, not badness)
    recovered_endpoint: str | None = None  # pre-encryption plaintext (intended/attempted)
    why: list[str] = Field(default_factory=list)
    evidence_degraded: bool = False  # single-class HIGH (evasion-consistent)


class MitreTechnique(BaseModel):
    id: str
    name: str
    tactic: str = ""
    evidence: list[str] = Field(default_factory=list)


class Coverage(BaseModel):
    adequate: bool = False
    activities_exercised: int = 0
    sensitive_apis_reached: int = 0
    emulator_detection_fired: bool = False
    note: str = ""


class ScoreResult(BaseModel):
    overall_priority: InvestigativePriority = InvestigativePriority.INCONCLUSIVE
    candidates: list[C2Candidate] = Field(default_factory=list)
    # Full static<->dynamic endpoint inventory (BOTH / STATIC_ONLY / DYNAMIC_ONLY) — the correlation matrix
    # the UI renders. Distinct from `candidates` (the subset that fired ≥1 scoring line). A DYNAMIC_ONLY
    # endpoint here is the "declares X but beacons to Y" lead even when it scored no independent line.
    endpoints: list[Endpoint] = Field(default_factory=list)
    coverage: Coverage = Field(default_factory=Coverage)
    mitre: list[MitreTechnique] = Field(default_factory=list)
    # benchmark, NOT a validated error rate — always with N + CI, split static/dynamic
    benchmark_note: str = (
        "Scores are investigative-priority triage. Any reported accuracy is a benchmark on an "
        "internal, non-representative evaluation set (N=…) with a confidence interval — not a "
        "validated tool error rate."
    )
    degradations: list[str] = Field(default_factory=list)


# ============================================================== custody ====
class CustodyEvent(BaseModel):
    seq: int
    ts: str
    actor: str                      # authenticated user (demo: seeded)
    action: str                     # acquired|analysed|read|export|print|delete|report_generated
    detail: str = ""
    prev_hash: str = ""
    event_hash: str = ""            # H(prev_hash || canonical(event)) — tamper-evident chain


# ============================================================= aggregate ===
class CaseResult(BaseModel):
    case_id: str
    sample_id: str
    package: str = ""
    priority: InvestigativePriority = InvestigativePriority.INCONCLUSIVE
    plain_english: str = ""
    static: StaticResult | None = None
    network: NetworkResult | None = None
    score: ScoreResult | None = None
    behavior_present: bool = False
    generated_at: str | None = None

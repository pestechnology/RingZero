// Mirrors backend/app/schemas.py (the frozen contract). Will be replaced by OpenAPI-generated
// types once the API lands; kept hand-written now so the dashboard is buildable offline.
// This build focuses on the STATIC side — the `static` field of CaseResult is the star.

export type InvestigativePriority =
  | "INCONCLUSIVE"
  | "LOW"
  | "MEDIUM"
  | "HIGH"
  | "CRITICAL";

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type EvidenceLine = "DESTINATION" | "PAYLOAD" | "BEHAVIOUR";
export type CorrelationClass = "BOTH" | "STATIC_ONLY" | "DYNAMIC_ONLY";
export type Binding = "authoritative" | "approximate" | "none";
export type ComponentKind = "activity" | "service" | "receiver" | "provider";

// ---- static schema ---------------------------------------------------------
export interface IOC {
  type: string; // domain|ipv4|ipv6|url|email|phone|wallet_btc|telegram_token|discord_webhook|firebase|jwt|apikey|base64
  value: string;
  provenance: string; // where found: dex class/method, asset path, resource id, manifest, so:<lib>
  decoded_from?: string | null;
}

export interface SigningCert {
  subject: string;
  issuer: string;
  serial: string;
  sha256: string; // public-key/cert fingerprint (family pivot)
  not_before?: string | null;
  not_after?: string | null;
  scheme: string; // v1/v2/v3
  is_debug: boolean; // CN=Android Debug
  is_self_signed: boolean; // informational only — ALL android apps are self-signed
  brand_mismatch?: boolean | null;
}

export interface Permission {
  name: string;
  severity: Severity;
  category: string;
}

export interface Component {
  kind: ComponentKind;
  name: string;
  exported: boolean;
  permission?: string | null;
  intent_filters: string[];
}

export interface StaticResult {
  package: string;
  app_label?: string | null;
  version_name?: string | null;
  version_code?: number | null;
  min_sdk?: number | null;
  target_sdk?: number | null;
  md5: string;
  sha1: string;
  sha256: string;
  cert: SigningCert;
  permissions: Permission[];
  dangerous_combos: string[];
  components: Component[];
  iocs: IOC[];
  yara_hits: string[];
  packer_score: number; // 0..100 obfuscation heuristic
  packer_names: string[];
  dynamic_load_signals: string[]; // DexClassLoader/reflection
  suspicious_apis?: string[]; // sa2.0 — notable API capabilities
  anti_analysis?: string[]; // sa2.0 — evasion indicators (emulator/root/frida/xposed)
  entropy?: number | null; // sa2.0 — max byte-entropy across dex/so/assets (0..8)
  static_extraction_yield: number; // count of usable plaintext IOCs
  native_abis: string[];
  abi_supported?: boolean | null; // matches sandbox ABI? null = no native libs
  must_run_dynamically: boolean;
  notes: string[];
  ai_summary?: string | null; // generated plain-English summary for investigators
  encrypted_payloads?: string[]; // high-entropy staged blobs (stage-2)
}

// ---- network (populated once dynamic runs; mirrors backend NetworkResult) ----
export interface Beacon {
  dst_ip: string;
  dst_port: number;
  count: number;
  interval_mean_s?: number | null;
  jitter?: number | null; // stdev/mean; <0.10 metronomic
  regular: boolean;
  periodicity_inconclusive: boolean; // <4 samples
}

export interface Flow {
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  proto: string;
  packets: number;
  bytes_out: number;
  bytes_in: number;
  ts_first?: number | null;
  ts_last?: number | null;
  had_dns: boolean; // false = direct-IP, no DNS
}

export interface NetworkResult {
  dns: Record<string, unknown>[]; // {qname, answers[]}
  tls: Record<string, unknown>[]; // {sni, cert_cn, issuer}
  http: Record<string, unknown>[]; // {host, uri, method, user_agent}
  flows: Flow[];
  beacons: Beacon[];
  dns_map: Record<string, string[]>; // domain -> resolved IPs
}

// ---- score / correlation (populated once dynamic runs; MITRE works from static) ----
export interface SignalHit {
  name: string;
  line: EvidenceLine;
  value: number;
  weight: number;
  contribution: number;
  capped: boolean;
  evidence: string;
}

export interface Endpoint {
  key: string;
  host?: string | null;
  ip?: string | null;
  correlation_class: CorrelationClass;
  resolved_ips: string[];
  asn?: number | null;
  asn_org?: string | null;
  country?: string | null;
  inconsistency?: string | null;
}

export interface C2Candidate {
  endpoint: Endpoint;
  priority: InvestigativePriority;
  score: number;
  lines_fired: EvidenceLine[];
  signals: SignalHit[];
  binding: Binding;
  service?: string | null;
  recovered_endpoint?: string | null;
  why: string[];
  evidence_degraded: boolean;
}

export interface Coverage {
  adequate: boolean;
  activities_exercised: number;
  sensitive_apis_reached: number;
  emulator_detection_fired: boolean;
  note: string;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  evidence: string[];
}

export interface ScoreResult {
  overall_priority: InvestigativePriority;
  candidates: C2Candidate[];
  // Full static<->dynamic endpoint inventory (BOTH / STATIC_ONLY / DYNAMIC_ONLY) — the correlation
  // matrix the UI renders. Distinct from `candidates` (the subset that fired ≥1 scoring line).
  endpoints: Endpoint[];
  coverage: Coverage;
  mitre: MitreTechnique[];
  benchmark_note: string;
  degradations: string[];
}

export interface CaseResult {
  case_id: string;
  sample_id: string;
  package: string;
  priority: InvestigativePriority;
  plain_english: string;
  static?: StaticResult | null;
  network?: NetworkResult | null;
  score?: ScoreResult | null;
  behavior_present: boolean;
  generated_at?: string | null;
}

// ---- async case envelope: GET /api/cases/{id} while the dynamic run is in flight ----
export type CaseStatus = "running" | "done" | "error";

export interface CaseEnvelope {
  status: CaseStatus;
  stage: string; // human-readable current pipeline stage, e.g. "Detonating in sandbox"
  result: CaseResult | null;
  error?: string | null;
}

// ---- UI helpers — priority is a triage lead, never a "verdict" -------------
export const PRIORITY_LABEL: Record<InvestigativePriority, string> = {
  INCONCLUSIVE: "Inconclusive — possible evasion",
  LOW: "Low",
  MEDIUM: "Medium",
  HIGH: "High",
  CRITICAL: "Critical",
};

// maps to CSS token names in globals.css (crit/high/med/low/inconc)
export const SEVERITY_TOKEN: Record<Severity | InvestigativePriority, string> = {
  CRITICAL: "crit",
  HIGH: "high",
  MEDIUM: "med",
  LOW: "low",
  INCONCLUSIVE: "inconc",
};

export const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

"use client";

import {
  Play,
  Radar,
  ShieldAlert,
  Activity,
  Waypoints,
  Network,
  Database,
  Antenna,
  KeyRound,
  Loader2,
  Radio,
  Lock,
  Eye,
  TriangleAlert,
  CircleSlash,
  CheckCircle2,
} from "lucide-react";
import type { CaseResult, C2Candidate } from "@/lib/types";
import { SeverityBadge, StatTile, Chip } from "./primitives";

// The controlled-detonation process, shown as an informational reference. During a live run the
// banner shows the REAL current stage; these are not faked as "done".
const PROCESS_STEPS = [
  { label: "Provision sealed sandbox", desc: "Fail-closed egress + sinkhole", icon: <Lock size={15} /> },
  { label: "Boot clean snapshot", desc: "Golden image, pre-instrumented", icon: <Activity size={15} /> },
  { label: "Attach Frida hooks", desc: "SSL_write / SSL_read plaintext capture", icon: <Radar size={15} /> },
  { label: "Install & grant", desc: "APK installed, runtime perms granted", icon: <KeyRound size={15} /> },
  { label: "Stimulate", desc: "Robot user + SMS / GPS / boot triggers", icon: <Play size={15} /> },
  { label: "Capture behaviour", desc: "Recording APIs, network, plaintext", icon: <Eye size={15} /> },
  { label: "Collect evidence", desc: "behavior.json + raw.pcap", icon: <Database size={15} /> },
  { label: "Revert securely", desc: "VM rolled back to clean state", icon: <Waypoints size={15} /> },
];

const SERVICE_ICON: Record<string, React.ReactNode> = {
  firebase: <Database size={16} />,
  telegram: <Antenna size={16} />,
  discord: <Antenna size={16} />,
};

function Header() {
  return (
    <div className="mb-6">
      <div className="text-[11px] tracking-[1.5px] text-faint mb-1">PHASE 02 · DYNAMIC ANALYSIS</div>
      <h1 className="font-display text-[28px] font-semibold tracking-tight text-ink">Controlled Detonation</h1>
      <p className="mt-1 text-[14px] text-muted">
        Runtime behaviour recovered in a sealed, network-segmented sandbox. Results are investigative
        leads, not a verdict.
      </p>
    </div>
  );
}

function ProcessList({ activeLabel }: { activeLabel?: string }) {
  return (
    <div className="w-72 shrink-0">
      <div className="panel p-5">
        <div className="mb-3">
          <div className="font-display text-[15px] font-semibold text-ink">Detonation process</div>
          <div className="text-xs text-muted">The controlled run, step by step</div>
        </div>
        <ul className="divide-y divide-[color:var(--line)]">
          {PROCESS_STEPS.map((step, i) => {
            const token = (activeLabel ?? "").toLowerCase().trim().split(" ")[0] ?? "";
            const active = token.length > 2 && step.label.toLowerCase().includes(token);
            return (
              <li key={i} className="flex items-start gap-3 py-3 first:pt-0 last:pb-0">
                <span
                  className={`mt-0.5 grid h-6 w-6 shrink-0 place-items-center rounded-lg ${
                    active
                      ? "bg-[color:var(--accent)] text-white"
                      : "bg-sunken text-faint"
                  }`}
                >
                  {step.icon}
                </span>
                <div className="min-w-0 flex-1">
                  <div className={`text-[14px] font-semibold leading-snug ${active ? "text-[color:var(--accent-strong)]" : "text-ink"}`}>
                    {step.label}
                  </div>
                  <div className="mt-0.5 break-words text-[12.5px] text-muted">{step.desc}</div>
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}

// ---- live "detonating" state ------------------------------------------------
function RunningView({ stage }: { stage: string }) {
  const label = stage?.trim() || "Detonating in sandbox";
  return (
    <div className="max-w-5xl mx-auto">
      <Header />
      <div className="flex gap-6">
        <ProcessList activeLabel={label} />
        <div className="flex-1 min-w-0 space-y-6">
          <div className="panel relative overflow-hidden">
            <div className="absolute inset-x-0 top-0 h-1.5" style={{ background: "var(--accent)" }} />
            <div className="p-6">
              <div className="flex items-start gap-4">
                <div className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-[color:var(--accent-tint)] text-[color:var(--accent)]">
                  <Loader2 size={24} className="spin" />
                </div>
                <div className="flex-1">
                  <div className="eyebrow mb-1">now running</div>
                  <div className="font-display text-[20px] font-semibold text-ink">Detonating in sandbox…</div>
                  <p className="mt-2 text-[14.5px] text-body">
                    The sample is executing under instrumentation. Plaintext is captured at{" "}
                    <span className="font-mono">SSL_write</span> before encryption, this survives cert
                    pinning and TLS 1.3.
                  </p>
                  <div className="mt-4 flex items-center gap-2">
                    <Radio size={15} className="text-[color:var(--accent)]" />
                    <span className="font-mono text-[13px] text-[color:var(--accent-strong)]">{label}</span>
                  </div>
                </div>
              </div>
              <div className="mt-6 h-2.5 overflow-hidden rounded-full bg-sunken">
                <div className="barflow h-full w-2/3 rounded-full" />
              </div>
            </div>
          </div>

          <div className="panel p-6">
            <div className="text-[13.5px] leading-relaxed text-muted">
              A controlled run takes up to a couple of minutes: boot, hook, install, stimulate, capture,
              revert. The recovered C2 endpoint and the static↔dynamic correlation appear here the moment
              the run completes.
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ---- not-requested (static-only) state --------------------------------------
function NotRunView() {
  return (
    <div className="max-w-3xl mx-auto">
      <Header />
      <div className="panel relative overflow-hidden">
        <div className="absolute inset-x-0 top-0 h-1.5" style={{ background: "var(--inconc)" }} />
        <div className="p-7">
          <div className="flex items-start gap-4">
            <div className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-[color:var(--inconc-tint)] text-[color:var(--inconc)]">
              <CircleSlash size={24} />
            </div>
            <div>
              <div className="font-display text-[20px] font-semibold text-ink">Dynamic run not requested</div>
              <p className="mt-2 text-[14.5px] text-body">
                This sample was analysed statically only. Static analysis is blind to dormant, encrypted,
                and runtime-loaded behaviour, enable the dynamic run to recover the authoritative C2
                endpoint. A static-only pass is <b className="text-ink">inconclusive</b>, never “clean”.
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ---- inconclusive / possible-evasion state ----------------------------------
function InconclusiveView({ result }: { result: CaseResult }) {
  const degradations = result.score?.degradations ?? [];
  const cov = result.score?.coverage;
  return (
    <div className="max-w-5xl mx-auto">
      <Header />
      <div className="flex gap-6">
        <ProcessList />
        <div className="flex-1 min-w-0 space-y-6">
          <div className="panel relative overflow-hidden">
            <div className="absolute inset-x-0 top-0 h-1.5" style={{ background: "var(--med)" }} />
            <div className="p-6">
              <div className="flex items-start gap-4">
                <div className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-[color:var(--med-tint)] text-[color:var(--med)]">
                  <TriangleAlert size={24} />
                </div>
                <div className="flex-1">
                  <div className="flex items-center gap-3">
                    <div className="font-display text-[20px] font-semibold text-ink">
                      Inconclusive, possible evasion
                    </div>
                    <SeverityBadge level="INCONCLUSIVE" size="sm" />
                  </div>
                  <p className="mt-2 text-[14.5px] text-body">
                    The run completed but captured no confirming malicious behaviour. This is{" "}
                    <b className="text-ink">not</b> a clean result: the sample may be dormant, gated on a
                    trigger it never received, or actively evading the sandbox.
                    {cov?.emulator_detection_fired && (
                      <> Emulator-detection checks fired during the run, an evasion signal.</>
                    )}
                  </p>
                </div>
              </div>
            </div>
          </div>

          {cov && (
            <div className="grid grid-cols-2 gap-4 lg:grid-cols-3">
              <StatTile label="Activities exercised" value={cov.activities_exercised} sub="screens driven" icon={<Eye size={16} />} />
              <StatTile label="Sensitive APIs reached" value={cov.sensitive_apis_reached} sub="privacy-relevant calls" icon={<KeyRound size={16} />} />
              <StatTile
                label="Emulator detection"
                value={cov.emulator_detection_fired ? "Fired" : "None"}
                sub={cov.emulator_detection_fired ? "evasion-consistent" : "no evasion seen"}
                icon={<ShieldAlert size={16} />}
                token={cov.emulator_detection_fired ? "med" : undefined}
              />
            </div>
          )}

          {cov?.note && (
            <div className="panel p-5 text-[13.5px] text-body">{cov.note}</div>
          )}

          {degradations.length > 0 && <Degradations items={degradations} />}
        </div>
      </div>
    </div>
  );
}

function Degradations({ items }: { items: string[] }) {
  return (
    <div className="panel p-6">
      <div className="mb-1 font-display text-[1.25rem] font-bold text-ink">Run quality & limitations</div>
      <p className="mb-4 text-[13.5px] text-muted">
        Degradations distinguish a tool failure from genuine malware dormancy, recorded for the examiner.
      </p>
      <div className="space-y-2">
        {items.map((d, i) => (
          <div
            key={i}
            className="flex items-start gap-2 rounded-xl border p-3.5 text-[13.5px]"
            style={{ borderColor: "color-mix(in srgb, var(--med) 30%, transparent)", background: "var(--med-tint)" }}
          >
            <TriangleAlert size={15} className="mt-0.5 shrink-0 text-med" />
            <span className="text-ink">{d}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ---- recovered-C2 candidate card --------------------------------------------
function RecoveredC2Card({ c }: { c: C2Candidate }) {
  const svc = c.service?.toLowerCase() ?? "";
  const icon = SERVICE_ICON[svc] ?? <Antenna size={16} />;
  return (
    <div className="rounded-xl border border-[color:color-mix(in_srgb,var(--crit)_38%,transparent)] bg-[color:var(--crit-tint)]/40 p-5">
      <div className="mb-3 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-crit">
          {icon}
          <span className="font-mono text-[12px] uppercase tracking-wider">{c.service ?? "recovered channel"}</span>
        </div>
        <SeverityBadge level={c.priority} size="sm" />
      </div>
      {c.recovered_endpoint ? (
        <div className="mb-3 break-all font-mono text-[15px] font-semibold text-ink">{c.recovered_endpoint}</div>
      ) : (
        <div className="mb-3 break-all font-mono text-[14px] text-ink">{c.endpoint.key}</div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {c.endpoint.host && <Chip><Network size={12} /> {c.endpoint.host}</Chip>}
        {c.endpoint.ip && <Chip>{c.endpoint.ip}</Chip>}
        {c.binding === "authoritative" && <Chip tone="danger"><Lock size={12} /> authoritative binding</Chip>}
        {c.evidence_degraded && <Chip tone="warn">single-class / evidence-degraded</Chip>}
      </div>
      {c.why.length > 0 && (
        <ul className="mt-3 space-y-1.5 border-t border-[color:color-mix(in_srgb,var(--crit)_20%,transparent)] pt-3">
          {c.why.map((w, i) => (
            <li key={i} className="flex items-start gap-2 text-[13px] text-body">
              <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-crit" />
              <span>{w}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ---- done state (behaviour captured) ----------------------------------------
function DoneView({ result }: { result: CaseResult }) {
  const score = result.score;
  const candidates = score?.candidates ?? [];
  const recovered = candidates.filter((c) => c.recovered_endpoint) ;
  const cov = score?.coverage;
  const degradations = score?.degradations ?? [];
  const net = result.network;
  const netActions =
    (net?.http?.length ?? 0) + (net?.dns?.length ?? 0) + (net?.flows?.length ?? 0);
  const topRecovered = recovered[0] ?? candidates[0];

  return (
    <div className="max-w-5xl mx-auto">
      <Header />
      <div className="flex gap-6">
        <ProcessList />
        <div className="flex-1 min-w-0 space-y-6">
          {/* Summary banner */}
          <div className="panel relative overflow-hidden">
            <div className="absolute inset-x-0 top-0 h-1.5" style={{ background: "var(--accent)" }} />
            <div className="p-6">
              <div className="flex items-start gap-4">
                <div className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-[color:var(--accent-tint)] text-[color:var(--accent)]">
                  <CheckCircle2 size={24} />
                </div>
                <div className="flex-1">
                  <div className="eyebrow mb-1">detonation complete</div>
                  <div className="font-display text-[20px] font-semibold text-ink">
                    {topRecovered?.recovered_endpoint
                      ? "App ran and revealed its live C2 endpoint"
                      : "App executed under instrumentation"}
                  </div>
                  <p className="mt-2 text-[14.5px] text-body">
                    {result.plain_english ||
                      "The sample executed in the sandbox. Recovered endpoints and correlation are below."}
                  </p>
                </div>
              </div>
            </div>
          </div>

          {/* Key facts */}
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <StatTile
              label="Behaviour"
              value={result.behavior_present ? "Captured" : "None"}
              sub={result.behavior_present ? "runtime actions observed" : "no confirming action"}
              icon={<Activity size={16} />}
              token={result.behavior_present ? "low" : "inconc"}
            />
            <StatTile
              label="C2 recovered"
              value={recovered.length || candidates.length}
              sub={topRecovered?.service ? `via ${topRecovered.service}` : "candidate endpoints"}
              icon={<Antenna size={16} />}
              token={recovered.length ? "crit" : undefined}
            />
            <StatTile
              label="Activities"
              value={cov?.activities_exercised ?? 0}
              sub={`${cov?.sensitive_apis_reached ?? 0} sensitive APIs reached`}
              icon={<Eye size={16} />}
            />
            <StatTile
              label="Network events"
              value={netActions}
              sub={cov?.emulator_detection_fired ? "emulator detection fired" : "DNS · HTTP · flows"}
              icon={<Network size={16} />}
              token={cov?.emulator_detection_fired ? "med" : undefined}
            />
          </div>

          {/* Recovered C2, the money shot */}
          <div className="panel p-6">
            <div className="mb-1 flex items-center gap-3">
              <h2 className="font-display text-[1.5rem] font-bold text-ink">Recovered C2 communications</h2>
            </div>
            <p className="mb-4 text-[15px] text-muted">
              Plaintext recovered before encryption via the native <span className="font-mono">SSL_write</span>{" "}
              hook, the authoritative destination the app actually tried to reach.
            </p>
            {candidates.length > 0 ? (
              <div className="space-y-3">
                {candidates.map((c, i) => (
                  <RecoveredC2Card key={c.endpoint.key + i} c={c} />
                ))}
              </div>
            ) : (
              <div className="rounded-xl border border-line bg-sunken p-5 text-[14px] text-body">
                No C2 endpoint was recovered in this run. If the app is expected to be malicious, treat this
                as <b className="text-ink">inconclusive, possible evasion</b>, not clean.
              </div>
            )}
          </div>

          {/* Coverage */}
          {cov && (
            <div className="panel p-6">
              <div className="mb-1 font-display text-[1.25rem] font-bold text-ink">Coverage</div>
              <p className="mb-4 text-[13.5px] text-muted">
                How much of the app the robot user actually exercised, low coverage weakens a “nothing found”
                reading.
              </p>
              <div className="flex flex-wrap gap-2">
                <Chip tone={cov.adequate ? "accent" : "warn"}>
                  {cov.adequate ? "coverage adequate" : "coverage limited"}
                </Chip>
                <Chip>{cov.activities_exercised} activities</Chip>
                <Chip>{cov.sensitive_apis_reached} sensitive APIs</Chip>
                {cov.emulator_detection_fired && <Chip tone="warn"><ShieldAlert size={12} /> emulator detection fired</Chip>}
              </div>
              {cov.note && <div className="mt-3 text-[13.5px] text-body">{cov.note}</div>}
            </div>
          )}

          {degradations.length > 0 && <Degradations items={degradations} />}
        </div>
      </div>

      <div className="mt-8 text-center text-[11px] text-faint">
        Captured in a sealed, network-segmented environment. Results support investigative triage only.
      </div>
    </div>
  );
}

// ============================================================== Component ===
export function DynamicStage({
  result,
  running,
  stage,
  runDynamic,
}: {
  result: CaseResult | null;
  running: boolean;
  stage: string;
  runDynamic: boolean;
}) {
  if (running) return <RunningView stage={stage} />;
  if (!runDynamic) return <NotRunView />;
  if (!result) return <RunningView stage={stage || "preparing sandbox"} />;

  // Done. Behaviour captured → full report; otherwise honest inconclusive/evasion state.
  const hasCandidates = (result.score?.candidates?.length ?? 0) > 0;
  if (!result.behavior_present && !hasCandidates) return <InconclusiveView result={result} />;
  return <DoneView result={result} />;
}

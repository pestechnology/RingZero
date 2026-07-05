"use client";

import {
  Crosshair,
  Antenna,
  Network,
  Database,
  Lock,
  ArrowRight,
  GitCompareArrows,
  FileText,
  ShieldAlert,
  Radar,
  CircleSlash,
} from "lucide-react";
import type {
  CaseResult,
  C2Candidate,
  Endpoint,
  CorrelationClass,
  InvestigativePriority,
} from "@/lib/types";
import { SeverityBadge, Chip, sevColor } from "./primitives";
import { SEVERITY_TOKEN } from "@/lib/types";

const SERVICE_ICON: Record<string, React.ReactNode> = {
  firebase: <Database size={16} />,
  telegram: <Antenna size={16} />,
  discord: <Antenna size={16} />,
};

// ---- top banner -------------------------------------------------------------
function TriageBanner({
  priority,
  plainEnglish,
}: {
  priority: InvestigativePriority;
  plainEnglish: string;
}) {
  const token = SEVERITY_TOKEN[priority];
  const flagged = priority === "CRITICAL" || priority === "HIGH";
  return (
    <div className="panel relative overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-1.5" style={{ background: sevColor(token) }} />
      <div className="p-7">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div
              className="grid h-11 w-11 shrink-0 place-items-center rounded-xl"
              style={{ background: `var(--${token}-tint)`, color: sevColor(token) }}
            >
              {flagged ? <ShieldAlert size={22} /> : <Radar size={22} />}
            </div>
            <div>
              <div className="eyebrow">Correlated triage</div>
              <div className="font-display text-[1.15rem] font-semibold text-ink">
                Static ↔ dynamic correlation
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="font-mono text-[11px] uppercase tracking-wider text-faint">
              Investigative priority
            </span>
            <SeverityBadge level={priority} size="lg" />
          </div>
        </div>
        {plainEnglish && (
          <p className="mt-5 text-[15px] leading-relaxed text-body">{plainEnglish}</p>
        )}
      </div>
    </div>
  );
}

// ---- C2 candidate card ------------------------------------------------------
function CandidateCard({ c }: { c: C2Candidate }) {
  const svc = c.service?.toLowerCase() ?? "";
  const icon = SERVICE_ICON[svc] ?? <Antenna size={16} />;
  return (
    <div className="overflow-hidden rounded-2xl border border-line bg-panel shadow-sm">
      <div
        className="flex items-center justify-between gap-3 border-b border-line px-5 py-3.5"
        style={{ background: "color-mix(in srgb, var(--crit) 6%, var(--panel))" }}
      >
        <div className="flex items-center gap-2 text-crit">
          {icon}
          <span className="font-mono text-[12.5px] uppercase tracking-wider">
            {c.service ?? "recovered channel"}
          </span>
        </div>
        <SeverityBadge level={c.priority} size="sm" />
      </div>
      <div className="p-5">
        {/* the money shot */}
        {c.recovered_endpoint ? (
          <>
            <div className="eyebrow mb-1">recovered endpoint</div>
            <div className="break-all font-mono text-[16px] font-semibold text-ink">
              {c.recovered_endpoint}
            </div>
          </>
        ) : (
          <>
            <div className="eyebrow mb-1">endpoint</div>
            <div className="break-all font-mono text-[15px] text-ink">{c.endpoint.key}</div>
          </>
        )}

        <div className="mt-3 flex flex-wrap items-center gap-2">
          {c.endpoint.host && (
            <Chip>
              <Network size={12} /> {c.endpoint.host}
            </Chip>
          )}
          {c.endpoint.ip && <Chip>{c.endpoint.ip}</Chip>}
          {c.binding === "authoritative" && (
            <Chip tone="danger">
              <Lock size={12} /> authoritative binding
            </Chip>
          )}
          {c.evidence_degraded && (
            <Chip tone="warn">evidence-degraded · single-class HIGH</Chip>
          )}
        </div>

        {c.evidence_degraded && (
          <div
            className="mt-3 rounded-xl border p-3 text-[13px] text-body"
            style={{
              borderColor: "color-mix(in srgb, var(--high) 30%, transparent)",
              background: "var(--high-tint)",
            }}
          >
            Elevated on a single evidence line (evasion-consistent), the sample resisted full
            observation, so this endpoint is promoted rather than zeroed. Corroborate before relying on
            it.
          </div>
        )}

        {c.why.length > 0 && (
          <ul className="mt-4 space-y-1.5">
            {c.why.map((w, i) => (
              <li key={i} className="flex items-start gap-2 text-[13.5px] text-body">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-crit" />
                <span>{w}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

// ---- correlation matrix -----------------------------------------------------
const COLS: {
  cls: CorrelationClass;
  title: string;
  blurb: string;
  prominent?: boolean;
}[] = [
  {
    cls: "STATIC_ONLY",
    title: "Static only",
    blurb: "Declared in code, never attempted at runtime, a dormant or decoy destination.",
  },
  {
    cls: "BOTH",
    title: "Both",
    blurb: "In the code AND contacted during the run, a confirmed destination.",
  },
  {
    cls: "DYNAMIC_ONLY",
    title: "Dynamic only",
    blurb: "Contacted at runtime but NOT in the static manifest, the “declares X, beacons to Y” lead.",
    prominent: true,
  },
];

function EndpointRow({ e, prominent }: { e: Endpoint; prominent?: boolean }) {
  return (
    <div className="px-4 py-3">
      <div className="flex items-start gap-2">
        <Network size={13} className={`mt-1 shrink-0 ${prominent ? "text-crit" : "text-faint"}`} />
        <div className="min-w-0 flex-1">
          <div className={`break-all font-mono text-[13px] ${prominent ? "font-semibold text-ink" : "text-ink"}`}>
            {e.key}
          </div>
          {(e.host || e.ip) && (
            <div className="mt-0.5 break-all font-mono text-[11.5px] text-faint">
              {[e.host, e.ip].filter(Boolean).join(" · ")}
            </div>
          )}
          {e.inconsistency && (
            <div
              className="mt-1.5 flex items-start gap-1.5 rounded-lg border px-2 py-1 text-[12px] leading-snug"
              style={{
                borderColor: "color-mix(in srgb, var(--crit) 28%, transparent)",
                background: "var(--crit-tint)",
                color: "var(--crit)",
              }}
            >
              <ArrowRight size={12} className="mt-0.5 shrink-0" />
              <span>{e.inconsistency}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function CorrelationMatrix({ endpoints }: { endpoints: Endpoint[] }) {
  const byClass = (cls: CorrelationClass) => endpoints.filter((e) => e.correlation_class === cls);
  return (
    <div className="panel p-6">
      <div className="mb-1 flex items-center gap-2">
        <GitCompareArrows size={20} className="text-[color:var(--accent)]" />
        <h2 className="font-display text-[1.5rem] font-bold text-ink">
          Static ↔ dynamic correlation matrix
        </h2>
      </div>
      <p className="mb-5 text-[15px] text-muted">
        Every destination, cross-referenced between the static manifest and the live run. The mismatches
        are the story, what a sample <i>declares</i> versus where it actually <i>goes</i>.
      </p>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {COLS.map((col) => {
          const items = byClass(col.cls);
          const prom = col.prominent;
          return (
            <div
              key={col.cls}
              className="flex flex-col overflow-hidden rounded-2xl border shadow-sm"
              style={
                prom
                  ? { borderColor: "color-mix(in srgb, var(--crit) 45%, transparent)" }
                  : { borderColor: "var(--line)" }
              }
            >
              <div
                className="border-b px-4 py-3"
                style={
                  prom
                    ? { background: "var(--crit-tint)", borderColor: "color-mix(in srgb, var(--crit) 30%, transparent)" }
                    : { background: "color-mix(in srgb, var(--ink) 3%, var(--panel))", borderColor: "var(--line)" }
                }
              >
                <div className="flex items-center justify-between">
                  <h3
                    className="font-display text-[14px] font-bold uppercase tracking-wide"
                    style={{ color: prom ? "var(--crit)" : "var(--ink)" }}
                  >
                    {col.title}
                  </h3>
                  <span
                    className="font-mono text-[12px] font-semibold"
                    style={{ color: prom ? "var(--crit)" : "var(--faint)" }}
                  >
                    {items.length}
                  </span>
                </div>
                <p className={`mt-1 text-[11.5px] leading-snug ${prom ? "text-crit/80" : "text-muted"}`}>
                  {col.blurb}
                </p>
              </div>
              <div className={`flex-1 divide-y divide-[color:var(--line)] ${prom && items.length ? "bg-[color:var(--crit-tint)]/20" : ""}`}>
                {items.length ? (
                  items.map((e, i) => <EndpointRow key={e.key + i} e={e} prominent={prom} />)
                ) : (
                  <div className="px-4 py-6 text-center font-mono text-[12px] text-faint">none</div>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ---- empty / graceful states ------------------------------------------------
function NoScoreView({ result }: { result: CaseResult }) {
  return (
    <div className="max-w-3xl mx-auto">
      <TriageBanner priority={result.priority} plainEnglish={result.plain_english} />
      <div className="panel mt-6 p-7">
        <div className="flex items-start gap-4">
          <div className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-[color:var(--inconc-tint)] text-[color:var(--inconc)]">
            <CircleSlash size={24} />
          </div>
          <div>
            <div className="font-display text-[19px] font-semibold text-ink">Correlation pending</div>
            <p className="mt-2 text-[14.5px] text-body">
              No dynamic run has been correlated against the static findings yet. Run a controlled
              detonation to recover the live endpoint set and build the static↔dynamic matrix. Static
              analysis alone is <b className="text-ink">inconclusive</b>, never “clean”.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================== Component ===
export function CorrelationView({ result }: { result: CaseResult | null }) {
  if (!result) {
    return (
      <div className="flex flex-col items-center justify-center py-24 text-center">
        <Crosshair size={40} className="mb-4 text-faint" />
        <h2 className="font-display text-[20px] font-bold text-ink">Score &amp; triage</h2>
        <p className="mt-2 max-w-md text-[14px] text-muted">
          Correlated results appear here once a sample has been analysed.
        </p>
      </div>
    );
  }

  const score = result.score;
  const candidates = score?.candidates ?? [];
  const endpoints = score?.endpoints ?? [];
  const priority = score?.overall_priority ?? result.priority;

  // Graceful degradation: no score at all (static-only case).
  if (!score) return <NoScoreView result={result} />;

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="mb-1">
        <div className="text-[11px] tracking-[1.5px] text-faint mb-1">PHASE 03 · SCORE &amp; TRIAGE</div>
      </div>

      <TriageBanner priority={priority} plainEnglish={result.plain_english} />

      {/* C2 candidates */}
      <div className="panel p-6">
        <div className="mb-1 flex items-center gap-2">
          <Antenna size={20} className="text-crit" />
          <h2 className="font-display text-[1.5rem] font-bold text-ink">C2 candidates</h2>
        </div>
        <p className="mb-5 text-[15px] text-muted">
          Endpoints that fired at least one scoring line, ranked by investigative priority. Each is an
          explainable lead, a triage priority with its reasons, never a verdict.
        </p>
        {candidates.length ? (
          <div className="space-y-4">
            {candidates.map((c, i) => (
              <CandidateCard key={c.endpoint.key + i} c={c} />
            ))}
          </div>
        ) : (
          <div className="flex items-start gap-3 rounded-2xl border border-line bg-sunken p-5">
            <FileText size={20} className="mt-0.5 shrink-0 text-faint" />
            <p className="text-[14.5px] leading-relaxed text-body">
              No endpoint reached the scoring threshold. If the sample is expected to be malicious, treat
              this as <b className="text-ink">inconclusive, possible evasion</b>, not clean.
            </p>
          </div>
        )}
      </div>

      {/* Static <-> dynamic matrix */}
      {endpoints.length ? (
        <CorrelationMatrix endpoints={endpoints} />
      ) : (
        <div className="panel p-6 text-[14px] text-muted">
          No endpoint inventory to correlate yet, the static and dynamic destination sets are both empty.
        </div>
      )}

      {score.benchmark_note && (
        <div className="rounded-2xl border border-line bg-sunken p-4 text-[12.5px] leading-relaxed text-muted">
          {score.benchmark_note}
        </div>
      )}
    </div>
  );
}

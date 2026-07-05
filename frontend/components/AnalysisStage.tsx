"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  Fingerprint,
  Package,
  KeyRound,
  Boxes,
  Radar,
  Crosshair,
  Check,
  CheckCircle2,
  X,
  RotateCcw,
  ArrowRight
} from "lucide-react";
import type { CaseResult } from "@/lib/types";
import { prescreen } from "@/lib/prescreen";
import {
  VerdictBanner,
  IntegrityDetail,
  ManifestDetail,
  PermissionsDetail,
  ComponentsDetail,
  IndicatorsDetail,
  MitreDetail
} from "./StaticReport";

type StepDef = {
  title: string;
  doing: string;
  icon: ReactNode;
  summarize: (d: CaseResult) => string;
  renderDetail: (d: CaseResult) => ReactNode;
};

const plural = (n: number, s: string) => `${n} ${s}${n === 1 ? "" : "s"}`;

const STEPS: StepDef[] = [
  {
    title: "File Validation",
    doing: "Validating file signature",
    icon: <Fingerprint size={18} />,
    summarize: (d) => `SHA-256 · ${d.static!.sha256.slice(0, 22)}…`,
    renderDetail: (d) => <IntegrityDetail s={d.static!} />,
  },
  {
    title: "App Identity",
    doing: "Reading app certificate",
    icon: <Package size={18} />,
    summarize: (d) => {
      const s = d.static!;
      return `${s.package} · v${s.version_name ?? "?"} · ${s.cert.scheme || "unsigned"}${
        s.cert.is_debug ? " · debug-key" : ""
      }`;
    },
    renderDetail: (d) => <ManifestDetail s={d.static!} />,
  },
  {
    title: "Permissions",
    doing: "Analyzing requested access",
    icon: <KeyRound size={18} />,
    summarize: (d) => {
      const s = d.static!;
      const hi = s.permissions.filter((p) => p.severity === "CRITICAL" || p.severity === "HIGH").length;
      return `${plural(s.permissions.length, "permission")} · ${hi} high-risk`;
    },
    renderDetail: (d) => <PermissionsDetail s={d.static!} />,
  },
  {
    title: "App Structure",
    doing: "Scanning hidden components",
    icon: <Boxes size={18} />,
    summarize: (d) => {
      const s = d.static!;
      const exp = s.components.filter((c) => c.exported).length;
      return `${plural(s.components.length, "component")} · ${exp} exported`;
    },
    renderDetail: (d) => <ComponentsDetail s={d.static!} />,
  },
  {
    title: "Suspicious Traces",
    doing: "Searching for hidden code",
    icon: <Radar size={18} />,
    summarize: (d) => {
      const s = d.static!;
      return `${s.static_extraction_yield} actionable IOCs`;
    },
    renderDetail: (d) => <IndicatorsDetail s={d.static!} />,
  },
  {
    title: "Risk Assessment",
    doing: "Calculating threat score",
    icon: <Crosshair size={18} />,
    summarize: (d) => {
      const flagged = prescreen(d.static!).flagged;
      return `${plural(d.score?.mitre.length ?? 0, "technique")} · ${flagged ? "FLAGGED" : "not flagged"}`;
    },
    renderDetail: (d) => <MitreDetail mitre={d.score?.mitre ?? []} />,
  },
];

const fmtSize = (b: number) => (b < 1024 * 1024 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(1)} MB`);

export function AnalysisStage({
  fileName,
  fileSize,
  uploadPct,
  result,
  error,
  onRetry,
}: {
  fileName: string;
  fileSize: number;
  uploadPct: number;
  result: CaseResult | null;
  error: string | null;
  onRetry: () => void;
}) {
  const [activeStep, setActiveStep] = useState(0);
  const [revealed, setRevealed] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  const [start] = useState(() => Date.now());
  const [selectedDetail, setSelectedDetail] = useState(-1);
  // Was the result already complete when this view mounted? If so (e.g. the analyst clicked back to the
  // Static step), show it fully at once instead of replaying the step-by-step reveal every single time.
  const hadResultAtMount = useRef(result != null);

  useEffect(() => {
    if (result || error) return;
    const t = setInterval(() => setElapsed((Date.now() - start) / 1000), 100);
    return () => clearInterval(t);
  }, [result, error, start]);

  useEffect(() => {
    if (result || error || uploadPct < 100) return;
    const t = setInterval(() => setActiveStep((i) => Math.min(STEPS.length - 1, i + 1)), 640);
    return () => clearInterval(t);
  }, [result, error, uploadPct]);

  useEffect(() => {
    if (uploadPct < 100 && !result) {
      setTimeout(() => setActiveStep(0), 0);
    }
  }, [uploadPct, result]);

  useEffect(() => {
    if (!result) return;
    if (hadResultAtMount.current) {
      // already-complete result (returning to this view), render it in full, no replay
      setRevealed(STEPS.length);
      setActiveStep(STEPS.length - 1);
      setSelectedDetail(-1);
      return;
    }
    setTimeout(() => setActiveStep(0), 0);
    let i = 0;
    const t = setInterval(() => {
      i += 1;
      setRevealed(i);
      setActiveStep(Math.min(STEPS.length - 1, i));
      if (i >= STEPS.length) {
        clearInterval(t);
        setSelectedDetail(-1); // Select the summary by default when finished
      }
    }, 320);
    return () => clearInterval(t);
  }, [result]);

  const finished = result != null && revealed >= STEPS.length;
  const done = finished || !!error;
  const current = STEPS[Math.min(activeStep, STEPS.length - 1)];
  const progress = result ? revealed : Math.min(STEPS.length - 1, activeStep) + 1;

  function statusOf(i: number): "pending" | "active" | "done" | "error" {
    if (error && i === activeStep && !result) return "error";
    if (i < revealed) return "done";
    if (result && i === revealed) return "active";
    if (!result && !error && i === activeStep) return "active";
    return "pending";
  }

  return (
    <div className={`mx-auto w-full transition-all duration-700 ${finished ? "max-w-[1200px]" : "max-w-2xl"}`}>
      <div className="mb-5 flex flex-wrap items-baseline justify-between gap-2">
        <div className="text-[11px] tracking-[1.5px] text-faint">STATIC ANALYSIS</div>
        <div className="font-mono text-[12.5px] text-faint">
          <span className="text-muted">{fileName}</span>  {fmtSize(fileSize)}
        </div>
      </div>

      <div className="relative">
        
        {/* Left Column / Full Width when not finished */}
        <div className={`flex flex-col gap-4 transition-all duration-700 ${finished ? "w-[400px]" : "w-full"}`}>
          
          {/* prominent CURRENT-STAGE banner */}
          <div 
            onClick={() => finished && setSelectedDetail(-1)}
            className={`panel overflow-hidden p-6 transition-all ${finished ? "cursor-pointer border-2" : ""} ${
              finished && selectedDetail === -1 ? "border-[color:var(--accent)] bg-[color:color-mix(in_srgb,var(--accent)_3%,transparent)]" : "border-transparent"
            }`}
          >
            <div className="flex items-start gap-4">
              <div
                className={`grid h-12 w-12 shrink-0 place-items-center rounded-2xl transition-colors ${
                  error
                    ? "bg-[color:var(--crit)] text-white"
                    : finished
                      ? "bg-[color:var(--accent-strong)] text-white"
                      : "bg-[color:var(--accent-tint)] text-[color:var(--accent)]"
                }`}
              >
                {error ? <X size={24} /> : finished ? <CheckCircle2 size={24} /> : current.icon}
              </div>
              <div className="min-w-0 flex-1">
                <div className="eyebrow mb-1">
                  {error ? "halted" : finished ? "complete" : uploadPct < 100 ? "uploading" : "now analysing"}
                </div>
                <h2 className="font-display text-[1.4rem] font-bold leading-tight text-ink">
                  {error ? "Analysis failed" : finished ? "Static analysis complete" : uploadPct < 100 ? `Receiving sample · ${uploadPct}%` : current.doing}
                </h2>
                {!error && (
                  <p className="mt-1.5 text-[13.5px] text-muted leading-snug">
                    {finished
                      ? "View the primary verdict summary, or click a step below to inspect detailed evidence."
                      : `Step ${Math.min(progress, STEPS.length)} of ${STEPS.length} · ${current.title}`}
                  </p>
                )}
              </div>
              {!done && (
                <div className="shrink-0 text-right font-mono text-[13px] text-faint">{elapsed.toFixed(1)}s</div>
              )}
            </div>

            {/* progress bar */}
            {!finished && (
              <div className="mt-6 h-2.5 overflow-hidden rounded-full bg-sunken">
                <div
                  className={`h-full rounded-full ${!done ? "barflow" : ""}`}
                  style={{
                    width: `${(progress / STEPS.length) * 100}%`,
                    background: done && !error ? "var(--accent)" : error ? "var(--crit)" : undefined,
                    transition: "width 0.4s ease",
                  }}
                />
              </div>
            )}
          </div>

          {/* checklist */}
          <div className="panel overflow-hidden min-h-[500px]">
            <ol>
              {STEPS.map((step, i) => {
                const st = statusOf(i);
                const lastRow = i === STEPS.length - 1;
                const isSelected = finished && selectedDetail === i;
                
                return (
                  <li
                    key={i}
                    onClick={() => finished && setSelectedDetail(i)}
                    className={`flex items-center gap-4 px-5 py-4 transition-all duration-300
                      ${!lastRow ? "border-b border-line" : ""}
                      ${finished ? "cursor-pointer hover:bg-[color:var(--hover)]" : ""}
                      ${isSelected ? "bg-[color:color-mix(in_srgb,var(--accent)_6%,transparent)]" : ""}
                    `}
                  >
                    <StepNode status={st} icon={step.icon} />
                    <div className="min-w-0 flex-1">
                      <div
                        className={`text-[14px] font-semibold transition-colors ${
                          st === "pending" ? "text-faint" : st === "error" ? "text-crit" : "text-ink"
                        } ${isSelected ? "text-[color:var(--accent-strong)]" : ""}`}
                      >
                        {step.title}
                      </div>
                      {st === "done" && result && (
                        <div className={`rise mt-0.5 break-words font-mono text-[11.5px] transition-colors ${isSelected ? "text-ink" : "text-muted"}`}>
                          {step.summarize(result)}
                        </div>
                      )}
                    </div>
                    {isSelected && (
                      <ArrowRight size={16} className="text-[color:var(--accent)] shrink-0 opacity-70" />
                    )}
                    {st === "active" && !error && (
                      <span className="shrink-0 font-mono text-[11px] uppercase tracking-wider text-[color:var(--accent-soft)]">
                        working
                      </span>
                    )}
                  </li>
                );
              })}
            </ol>
          </div>

          {error && (
            <div className="rise mt-4 rounded-2xl border border-[color:color-mix(in_srgb,var(--crit)_35%,transparent)] bg-[color:var(--crit-tint)] p-5">
              <div className="font-display text-[17px] font-semibold text-crit">Could not analyse this sample</div>
              <p className="mt-1.5 break-words font-mono text-[13px] leading-relaxed text-body">{error}</p>
              <button
                onClick={onRetry}
                className="mt-4 inline-flex items-center gap-2 rounded-xl border border-line bg-panel px-4 py-2.5 text-[14px] font-medium text-ink transition-colors hover:bg-hover"
              >
                <RotateCcw size={15} /> Try another sample
              </button>
            </div>
          )}
        </div>

        {/* Right Column: Detailed View */}
        {finished && (
          <div className="absolute top-0 bottom-0 right-0 w-[calc(100%-400px-2rem)] animate-fade">
             <div className="panel overflow-hidden shadow-sm flex flex-col h-full bg-white">
               
               <div className="flex shrink-0 flex-col border-b border-[color:var(--accent)] bg-[color:var(--accent-soft)] px-8 py-7 shadow-sm">
                 <div className="text-[11.5px] tracking-[1.5px] text-white opacity-70 uppercase font-bold mb-1.5">
                   {selectedDetail === -1 ? "Primary Verdict" : "Detailed Evidence"}
                 </div>
                 <h3 className="font-display text-[1.85rem] font-bold leading-tight tracking-tight text-white">
                   {selectedDetail === -1 ? "Summary" : STEPS[selectedDetail].title}
                 </h3>
                 {selectedDetail !== -1 && (
                   <p className="mt-1.5 font-mono text-[13.5px] text-white opacity-80 max-w-lg leading-relaxed">
                     {STEPS[selectedDetail].doing}
                   </p>
                 )}
               </div>

               <div className="flex-1 overflow-y-auto scroll-yellow p-7 relative">
                 {selectedDetail === -1 ? (
                   <VerdictBanner data={result!} />
                 ) : (
                   STEPS[selectedDetail].renderDetail(result!)
                 )}
               </div>
             </div>
          </div>
        )}

      </div>
    </div>
  );
}

function StepNode({ status, icon }: { status: string; icon: ReactNode }) {
  const base = "grid h-7 w-7 shrink-0 place-items-center rounded-full transition-all duration-300";
  if (status === "done")
    return (
      <div className={`${base} bg-[color:var(--accent-strong)] text-white`}>
        <Check size={14} strokeWidth={3} />
      </div>
    );
  if (status === "error")
    return (
      <div className={`${base} bg-crit text-white`}>
        <X size={14} strokeWidth={3} />
      </div>
    );
  if (status === "active")
    return (
      <div className={`${base} border-2 border-[color:var(--accent)] bg-[color:var(--accent-tint)] text-[color:var(--accent)] relative`}>
        <span className="absolute -top-1 -right-1 flex h-2 w-2 rounded-full bg-[color:var(--accent)] animate-ping" />
        <span className="absolute -top-1 -right-1 h-2 w-2 rounded-full bg-[color:var(--accent)]" />
      </div>
    );
  return <div className={`${base} border border-line-strong bg-panel text-faint`}>{icon}</div>;
}

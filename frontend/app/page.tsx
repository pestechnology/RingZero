"use client";

import { useState } from "react";
import { ScanLine, Check, ChevronRight } from "lucide-react";
import { Uploader, type CaseMeta } from "@/components/Uploader";
import { AnalysisStage } from "@/components/AnalysisStage";
import { DynamicStage } from "@/components/DynamicStage";
import { CorrelationView } from "@/components/CorrelationView";
import { CaseReport } from "@/components/CaseReport";

import type { Screen } from "@/components/PipelineRail";
import { analyzeApk } from "@/lib/api";
import type { CaseResult } from "@/lib/types";

function BrandMark() {
  return (
    <div className="flex items-center gap-3">
      <div className="grid h-10 w-10 place-items-center rounded-2xl bg-[color:var(--accent)] text-white">
        <ScanLine size={20} strokeWidth={2.5} />
      </div>
      <div>
        <div className="font-display text-[1.45rem] font-semibold tracking-[-0.01em] text-ink">Snoop</div>
        <div className="text-[10px] font-medium tracking-[0.12em] text-faint -mt-0.5">APK THREAT ANALYSIS</div>
      </div>
    </div>
  );
}



type ViewMode = "report" | "examiner";

function ViewToggle({ view, onChange }: { view: ViewMode; onChange: (v: ViewMode) => void }) {
  const opts: { id: ViewMode; label: string }[] = [
    { id: "report", label: "Report" },
    { id: "examiner", label: "Examiner view" },
  ];
  return (
    <div className="inline-flex shrink-0 items-center rounded-full border border-line bg-panel p-1 text-[13px] font-medium shadow-sm">
      {opts.map((o) => (
        <button
          key={o.id}
          type="button"
          onClick={() => onChange(o.id)}
          aria-pressed={view === o.id}
          className={`rounded-full px-4 py-1.5 transition-colors ${
            view === o.id
              ? "bg-[color:var(--accent)] text-white"
              : "text-muted hover:text-ink"
          }`}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export default function Home() {
  const [screen, setScreen] = useState<Screen>("upload");
  const [view, setView] = useState<ViewMode>("report");
  const [selectedMacroStep, setSelectedMacroStep] = useState<number>(0);
  
  const [file, setFile] = useState<File | null>(null);
  const [, setMeta] = useState<CaseMeta | null>(null);
  const [uploadPct, setUploadPct] = useState(0);
  const [result, setResult] = useState<CaseResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [runDynamic, setRunDynamic] = useState(true);
  const [stage, setStage] = useState<string>("");
  const [dynamicRunning, setDynamicRunning] = useState(false);

  function reset() {
    setScreen("upload");
    setSelectedMacroStep(0);
    setFile(null);
    setResult(null);
    setError(null);
    setUploadPct(0);
    setStage("");
    setDynamicRunning(false);
  }

  async function start(f: File, m: CaseMeta, rd: boolean) {
    const id = `CID-2026-${String(Date.now()).slice(-4)}`;
    setFile(f);
    setMeta(m);
    setRunDynamic(rd);
    setResult(null);
    setError(null);
    setUploadPct(0);
    setStage("");
    setDynamicRunning(rd);
    setScreen("analyzing");
    setSelectedMacroStep(1); // Auto-focus static after ingest starts
    try {
      const r = await analyzeApk(f, {
        caseId: id,
        meta: { firNo: m.firNo, officer: m.officer, purpose: m.purpose },
        runDynamic: rd,
        onUploadProgress: setUploadPct,
        // Live updates while the sandbox detonates: thread the stage + any partial (static) result.
        onStage: (env) => {
          setStage(env.stage);
          setDynamicRunning(env.status === "running");
          if (env.result) setResult({ ...env.result, case_id: env.result.case_id || id });
        },
      });
      setResult({ ...r, case_id: r.case_id || id });
      setDynamicRunning(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setDynamicRunning(false);
    }
  }

  // 0 before upload; once a result is in hand every stage is complete (4 of 4); mid-run, Static is active.
  const progressStep = screen === "upload" ? 0 : result ? 4 : 1;

  // Report mode should show its calm progress state whenever an analysis is in flight — including the
  // static-only path (single request, dynamicRunning stays false) before the first result lands.
  const reportRunning = dynamicRunning || (screen === "analyzing" && !result && !error);

  return (
    <div className="flex min-h-screen bg-[var(--bg)]">
      {/* Pipeline sidebar — Examiner view only */}
      {view === "examiner" && (
        <aside className="hidden lg:flex w-64 shrink-0 flex-col border-r border-line bg-panel z-40">
          <div className="p-6">
            <BrandMark />
          </div>

          <div className="px-6 pt-2 flex-1">
            <div className="text-[10px] uppercase tracking-[1.5px] text-ink font-semibold mb-2 ml-1">Pipeline</div>
            <MacroPipeline
              progressStep={progressStep}
              selectedStep={selectedMacroStep}
              onSelect={setSelectedMacroStep}
            />
          </div>
        </aside>
      )}

      {/* Main area */}
      <div className="flex-1 flex flex-col min-w-0 relative">
        <header className="sticky top-0 z-30 border-b border-line bg-[var(--bg)]/80 backdrop-blur-md px-8 py-5 flex items-center justify-between gap-4">
          <div className="min-w-0">
            {view === "report" ? (
              <BrandMark />
            ) : (
              <h1 className="font-display text-[28px] font-bold tracking-tight text-ink">
                {selectedMacroStep === 0 && "Acquire"}
                {selectedMacroStep === 1 && "Static Analysis"}
                {selectedMacroStep === 2 && "Dynamic Analysis"}
                {selectedMacroStep === 3 && "Score & Triage"}
              </h1>
            )}
          </div>
          <ViewToggle view={view} onChange={setView} />
        </header>

        <main className="flex-1 px-8 py-8">
          {view === "report" ? (
            /* ── Report-first: plain-language, court-facing view ── */
            error ? (
              <div className="mx-auto max-w-xl">
                <div className="panel p-7 text-center">
                  <div className="font-display text-[18px] font-semibold text-ink">Analysis could not be completed</div>
                  <p className="mt-2 text-[14px] leading-relaxed text-muted">{error}</p>
                  <button
                    onClick={reset}
                    className="mt-5 rounded-2xl bg-[color:var(--accent)] px-6 py-3 text-[14.5px] font-semibold text-white transition hover:bg-[color:var(--accent-soft)]"
                  >
                    Start over
                  </button>
                </div>
              </div>
            ) : screen === "upload" ? (
              <div className="max-w-[700px] mx-auto flex flex-col items-center">
                <div className="text-center">
                  <h1 className="font-display text-[32px] font-semibold tracking-[-0.02em] text-ink mb-2">
                    Upload APK
                  </h1>
                </div>
                <Uploader onSubmit={start} />
              </div>
            ) : (
              <CaseReport result={result} running={reportRunning} stage={stage} />
            )
          ) : (
            /* ── Examiner view: the full pipeline experience (unchanged) ── */
            <>
              {selectedMacroStep === 0 && (
                <div className="max-w-[700px] mx-auto flex flex-col items-center">
                  <div className="text-center">
                    <h1 className="font-display text-[32px] font-semibold tracking-[-0.02em] text-ink mb-2">
                      Upload APK
                    </h1>
                  </div>
                  <Uploader onSubmit={start} />
                </div>
              )}

              {selectedMacroStep === 1 && screen === "analyzing" && file && (
                <AnalysisStage
                  fileName={file.name}
                  fileSize={file.size}
                  uploadPct={uploadPct}
                  result={result}
                  error={error}
                  onRetry={reset}
                />
              )}

              {selectedMacroStep === 2 && (
                <DynamicStage
                  result={result}
                  running={dynamicRunning}
                  stage={stage}
                  runDynamic={runDynamic}
                />
              )}

              {selectedMacroStep === 3 && <CorrelationView result={result} />}
            </>
          )}
        </main>
      </div>
    </div>
  );
}

/* Clean, professional Macro Pipeline controller */
function MacroPipeline({
  progressStep,
  selectedStep,
  onSelect,
}: {
  progressStep: number;
  selectedStep: number;
  onSelect: (i: number) => void;
}) {
  const steps = [
    { num: "01", title: "Acquire", desc: "Ingest & hash APK" },
    { num: "02", title: "Static", desc: "Manifest & IOCs" },
    { num: "03", title: "Dynamic", desc: "Controlled execution" },
    { num: "04", title: "Score", desc: "Correlate & triage" },
  ];

  return (
    <div className="relative space-y-0 py-2">
      {/* Static background line */}
      <div className="absolute bottom-10 left-[23px] top-6 w-[2px] bg-line" />
      
      {/* Active progress line */}
      <div 
        className="absolute left-[23px] top-6 w-[2px] bg-ink transition-all duration-500 ease-out"
        style={{ height: `${Math.max(0, Math.min(100, (progressStep / (steps.length - 1)) * 100))}%` }}
      />

      {steps.map((step, i) => {
        const isCompleted = i < progressStep;
        const isCurrentProgress = i === progressStep;
        const isSelected = i === selectedStep;
        const isClickable = i <= progressStep;
        
        return (
          <div 
            key={i} 
            onClick={() => isClickable && onSelect(i)}
            className={`group relative flex items-start gap-4 py-4 ${isClickable ? "cursor-pointer" : "cursor-not-allowed opacity-50"}`}
          >
            {/* Step Node */}
            <div className="relative z-10 flex flex-col items-center pl-2 pt-1">
              <div
                className={`flex h-8 w-8 items-center justify-center rounded-full border-[2px] transition-all duration-300 ${
                  isSelected
                    ? "border-ink bg-ink text-white shadow-md scale-110"
                    : isCompleted
                    ? "border-ink bg-white text-ink group-hover:bg-sunken"
                    : isCurrentProgress
                    ? "border-ink bg-white text-ink shadow-sm"
                    : "border-line bg-white text-faint"
                }`}
              >
                {isCompleted ? (
                  <Check size={14} strokeWidth={3} className={isSelected ? "text-white" : "text-ink"} />
                ) : (
                  <span className="font-mono text-[12px] font-bold tracking-tight">
                    {step.num}
                  </span>
                )}
              </div>
            </div>

            {/* Step Content Card */}
            <div
              className={`flex-1 rounded-xl p-3.5 transition-all duration-300 ${
                isSelected
                  ? "bg-white shadow-sm ring-1 ring-line"
                  : isClickable
                  ? "bg-transparent group-hover:bg-white/60"
                  : "bg-transparent"
              }`}
            >
              <div className="flex items-center justify-between">
                <div>
                  <div className={`font-display text-[15px] font-bold tracking-wide transition-colors ${isSelected ? "text-ink" : "text-ink/80"}`}>
                    {step.title}
                  </div>
                  <div className="mt-0.5 text-[13px] text-muted">{step.desc}</div>
                </div>
                {isSelected && (
                  <div className="text-ink animate-in fade-in slide-in-from-left-2">
                    <ChevronRight size={18} />
                  </div>
                )}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

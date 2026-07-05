import { Check, Lock, Loader2 } from "lucide-react";
import type { ReactNode } from "react";

export type Screen = "upload" | "analyzing" | "report";
type PhaseStatus = "done" | "active" | "upcoming" | "locked";

const PHASES = [
  { title: "Acquire", desc: "Ingest the APK" },
  { title: "Static", desc: "Extract indicators" },
  { title: "Dynamic", desc: "Controlled execution" },
  { title: "Score", desc: "Correlate & triage" },
];

function statusFor(i: number, screen: Screen): PhaseStatus {
  if (i === 0) return screen === "upload" ? "active" : "done";
  if (i === 1) return screen === "upload" ? "upcoming" : screen === "analyzing" ? "active" : "done";
  if (i === 2) return screen === "report" ? "upcoming" : "locked";
  return "locked";
}

// Beautiful geometric node using shapes
function StepShape({ status, n, running }: { status: PhaseStatus; n: number; running?: boolean }) {
  const common = "flex h-9 w-9 items-center justify-center rounded-2xl font-mono text-[13px] font-semibold shrink-0 transition-all";

  if (status === "done") {
    return (
      <div className={`${common} bg-[color:var(--accent)] text-white shadow-sm`}>
        <Check size={17} strokeWidth={3} />
      </div>
    );
  }

  if (status === "active") {
    return (
      <div className={`${common} border-[1.5px] border-[color:var(--accent)] bg-[color:var(--accent-tint)] text-[color:var(--accent)]`}>
        {running ? <Loader2 size={15} className="spin" /> : n}
      </div>
    );
  }

  return (
    <div className={`${common} border border-line bg-panel text-faint`}>
      {status === "locked" ? <Lock size={13} /> : n}
    </div>
  );
}

export function PipelineRail({ screen }: { screen: Screen }) {
  return (
    <div className="space-y-3 pt-1">
      {PHASES.map((p, i) => {
        const st = statusFor(i, screen);
        const isActive = st === "active";
        const isDone = st === "done";

        return (
          <div key={i} className="flex items-start gap-3.5">
            <StepShape status={st} n={i + 1} running={screen === "analyzing" && i === 1} />

            <div className="pt-1 leading-tight">
              <div className={`text-[15px] font-semibold ${isActive || isDone ? "text-ink" : "text-faint"}`}>
                {p.title}
              </div>
              <div className="text-[12.5px] text-muted mt-px">{p.desc}</div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

// Compact elegant horizontal version (mobile)
export function PipelineStrip({ screen }: { screen: Screen }) {
  return (
    <div className="flex items-center gap-2 overflow-x-auto">
      {PHASES.map((p, i) => {
        const st = statusFor(i, screen);
        return (
          <div key={i} className="flex items-center gap-1.5">
            <div
              className={`h-5 w-5 rounded-lg flex items-center justify-center text-[10px] font-mono font-semibold border ${
                st === "done" ? "bg-[color:var(--accent)] text-white border-transparent" :
                st === "active" ? "border-[color:var(--accent)] text-[color:var(--accent)]" : "border-line text-faint"
              }`}
            >
              {st === "done" ? <Check size={11} strokeWidth={3.5} /> : st === "active" ? (i + 1) : (i + 1)}
            </div>
            <span className={`text-[12px] font-medium whitespace-nowrap ${st === "active" ? "text-ink" : "text-muted"}`}>
              {p.title}
            </span>
          </div>
        );
      })}
    </div>
  );
}

import type { ReactNode } from "react";
import { ChevronRight } from "lucide-react";
import type { Severity, InvestigativePriority } from "@/lib/types";
import { SEVERITY_TOKEN } from "@/lib/types";

export function sevColor(token: string): string {
  return `var(--${token})`;
}
export function sevTint(token: string): string {
  return `var(--${token}-tint)`;
}
export function sevOf(s: Severity | InvestigativePriority): string {
  return SEVERITY_TOKEN[s];
}

/** Solid severity pill. */
export function SeverityBadge({
  level,
  children,
  size = "md",
}: {
  level: Severity | InvestigativePriority;
  children?: ReactNode;
  size?: "sm" | "md" | "lg";
}) {
  const token = sevOf(level);
  const pad =
    size === "lg"
      ? "px-3.5 py-1.5 text-[13px]"
      : size === "sm"
        ? "px-2 py-0.5 text-[11px]"
        : "px-3 py-1 text-[12px]";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full font-mono font-semibold uppercase tracking-wide ${pad}`}
      style={{
        color: sevColor(token),
        backgroundColor: sevTint(token),
        border: `1px solid color-mix(in srgb, ${sevColor(token)} 32%, transparent)`,
      }}
    >
      <span
        className="inline-block h-1.5 w-1.5 rounded-full"
        style={{ backgroundColor: sevColor(token) }}
      />
      {children ?? level}
    </span>
  );
}

export function SeverityDot({ level, size = 9 }: { level: Severity | InvestigativePriority; size?: number }) {
  return (
    <span
      className="inline-block shrink-0 rounded-full"
      style={{ width: size, height: size, backgroundColor: sevColor(sevOf(level)) }}
    />
  );
}

export function Chip({
  children,
  tone = "neutral",
  className = "",
}: {
  children: ReactNode;
  tone?: "neutral" | "accent" | "warn" | "danger";
  className?: string;
}) {
  const tones: Record<string, string> = {
    neutral: "bg-sunken text-muted border-line",
    accent:
      "text-accent border-[color:color-mix(in_srgb,var(--accent)_28%,transparent)] bg-[color:var(--accent-tint)]",
    warn: "text-high border-[color:color-mix(in_srgb,var(--high)_30%,transparent)] bg-[color:var(--high-tint)]",
    danger: "text-crit border-[color:color-mix(in_srgb,var(--crit)_32%,transparent)] bg-[color:var(--crit-tint)]",
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-[12.5px] ${tones[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

/** Big at-a-glance metric tile. */
export function StatTile({
  label,
  value,
  sub,
  icon,
  token,
}: {
  label: string;
  value: ReactNode;
  sub?: string;
  icon?: ReactNode;
  token?: string;
}) {
  return (
    <div
      className="panel flex flex-col gap-1.5 p-5"
      style={token ? { borderColor: `color-mix(in srgb, ${sevColor(token)} 34%, transparent)` } : undefined}
    >
      <div className="flex items-center justify-between">
        <span className="eyebrow">{label}</span>
        {icon && <span className="text-faint">{icon}</span>}
      </div>
      <div
        className={`font-display font-semibold leading-none break-words ${
          typeof value === "string" ? "text-[1.9rem]" : "text-[2.6rem]"
        }`}
        style={token ? { color: sevColor(token) } : { color: "var(--ink)" }}
      >
        {value}
      </div>
      {sub && <div className="text-[13px] leading-snug text-muted">{sub}</div>}
    </div>
  );
}

/** Horizontal 0..max meter. */
export function Meter({
  value,
  max = 100,
  token = "high",
  label,
}: {
  value: number;
  max?: number;
  token?: string;
  label?: string;
}) {
  const pct = Math.max(0, Math.min(100, (value / max) * 100));
  return (
    <div>
      {label && (
        <div className="mb-2 flex items-center justify-between text-[13.5px]">
          <span className="text-muted">{label}</span>
          <span className="font-mono font-semibold" style={{ color: sevColor(token) }}>
            {value}
            <span className="text-faint">/{max}</span>
          </span>
        </div>
      )}
      <div className="h-2.5 overflow-hidden rounded-full bg-sunken">
        <div
          className="h-full rounded-full"
          style={{
            width: `${pct}%`,
            background: `linear-gradient(90deg, color-mix(in srgb, ${sevColor(token)} 50%, transparent), ${sevColor(token)})`,
          }}
        />
      </div>
    </div>
  );
}

/** key : value row. */
export function KeyVal({ k, children, mono = true }: { k: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="flex flex-col gap-1 border-b border-line py-3 last:border-b-0 sm:flex-row sm:items-baseline sm:gap-5">
      <dt className="w-44 shrink-0 text-[13.5px] text-faint">{k}</dt>
      <dd className={`min-w-0 break-words text-[14.5px] text-ink ${mono ? "font-mono" : ""}`}>{children}</dd>
    </div>
  );
}

/** Progressive disclosure, the "Show technical details" bar. Native <details>, closed by default, so a
 *  non-technical reader is never shown jargon unless they choose to open it. */
export function Collapse({
  label = "Show technical details",
  children,
  tone = "muted",
}: {
  label?: string;
  children: ReactNode;
  tone?: "muted" | "line";
}) {
  return (
    <details className="group mt-3 rounded-xl border border-line bg-sunken/40 open:bg-sunken/60">
      <summary className="flex cursor-pointer select-none list-none items-center gap-1.5 px-3.5 py-2.5 text-[12.5px] font-medium text-muted transition-colors hover:text-ink [&::-webkit-details-marker]:hidden">
        <ChevronRight size={14} className="shrink-0 transition-transform duration-200 group-open:rotate-90" />
        {label}
      </summary>
      <div className={`border-t border-line px-3.5 py-3 text-[13px] ${tone === "muted" ? "text-muted" : "text-ink"}`}>
        {children}
      </div>
    </details>
  );
}

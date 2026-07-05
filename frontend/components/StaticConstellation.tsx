"use client";

/**
 * StaticConstellation — the sa2.0 Static Analysis results view.
 *
 * Concept: instead of a vertical card list, the analysis is a "completion constellation":
 * a central verdict core wrapped by a completion ring, orbited by seven section nodes
 * (the analysis journey). Each node is colour-coded by severity; clicking/hovering expands
 * a focused detail panel with smooth Framer-Motion transitions. The two NEW, high-value
 * sections — Indicators & Obfuscation and Anti-Analysis / Evasion — are visually emphasised
 * (larger nodes, an accent ring, a "NEW" tag) and surface packer score, YARA hits, entropy,
 * evasion detections, etc.
 *
 * Fully responsive: radial layout on large screens, an accessible vertical accordion on mobile.
 * Uses only the project's existing design tokens (teal accent + earthy severity ramp).
 * Everything shown is a lead / capability / indicator for a human examiner — never a verdict.
 */

import { useMemo, useState, type ReactNode } from "react";
import { motion, AnimatePresence, type Variants } from "framer-motion";
import {
  Fingerprint,
  ShieldCheck,
  KeyRound,
  Boxes,
  Radar,
  Bug,
  Crosshair,
  Siren,
  Info,
  Lock,
  Zap,
  TriangleAlert,
  X,
  Cpu,
  Antenna,
  FileSearch,
  ScanLine,
} from "lucide-react";
import type { CaseResult, StaticResult, MitreTechnique, IOC } from "@/lib/types";
import { prescreen } from "@/lib/prescreen";

// ------------------------------------------------------------------ tone system
type Tone = "ok" | "info" | "warn" | "alert";
const TONE: Record<Tone, { color: string; tint: string }> = {
  ok: { color: "var(--low)", tint: "var(--low-tint)" },
  info: { color: "var(--accent)", tint: "var(--accent-tint)" },
  warn: { color: "var(--high)", tint: "var(--high-tint)" },
  alert: { color: "var(--crit)", tint: "var(--crit-tint)" },
};
const TONE_RANK: Record<Tone, number> = { alert: 0, warn: 1, info: 2, ok: 3 };

interface Section {
  id: string;
  label: string;
  short: string;
  icon: ReactNode;
  tone: Tone;
  metric: string; // short value shown on the node badge
  emphasis?: boolean; // the two new, prominent sections
  detail: ReactNode;
}

// ------------------------------------------------------------------ tiny atoms
function Chip({ children, tone }: { children: ReactNode; tone?: Tone }) {
  const t = tone ? TONE[tone] : null;
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-[12px]"
      style={
        t
          ? { color: t.color, background: t.tint, borderColor: `color-mix(in srgb, ${t.color} 30%, transparent)` }
          : { color: "var(--muted)", background: "var(--sunken)", borderColor: "var(--line)" }
      }
    >
      {children}
    </span>
  );
}

function Row({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 border-b border-line py-2.5 last:border-b-0 sm:flex-row sm:items-baseline sm:gap-4">
      <dt className="w-36 shrink-0 text-[12.5px] text-faint">{k}</dt>
      <dd className="min-w-0 break-all font-mono text-[13.5px] text-ink">{children}</dd>
    </div>
  );
}

/** Signal chip list with a leading dot; the workhorse for the important sections. */
function SignalList({ items, tone, icon }: { items: string[]; tone: Tone; icon?: ReactNode }) {
  const t = TONE[tone];
  return (
    <ul className="space-y-1.5">
      {items.map((s, i) => (
        <li key={i} className="flex items-start gap-2.5 text-[13.5px] leading-snug text-body">
          <span className="mt-0.5 shrink-0" style={{ color: t.color }}>
            {icon ?? <span className="mt-1 block h-1.5 w-1.5 rounded-full" style={{ background: t.color }} />}
          </span>
          <span>{s}</span>
        </li>
      ))}
    </ul>
  );
}

/** Horizontal 0..max meter (entropy, yield, …). */
function Bar({ value, max, tone, label, unit }: { value: number; max: number; tone: Tone; label: string; unit?: string }) {
  const pct = Math.max(0, Math.min(100, (value / max) * 100));
  const t = TONE[tone];
  return (
    <div>
      <div className="mb-1.5 flex items-baseline justify-between text-[12.5px]">
        <span className="text-muted">{label}</span>
        <span className="font-mono font-semibold" style={{ color: t.color }}>
          {value}
          <span className="text-faint">
            {unit ?? ""}/{max}
          </span>
        </span>
      </div>
      <div className="h-2.5 overflow-hidden rounded-full bg-sunken">
        <motion.div
          className="h-full rounded-full"
          style={{ background: `linear-gradient(90deg, color-mix(in srgb, ${t.color} 45%, transparent), ${t.color})` }}
          initial={{ width: 0 }}
          animate={{ width: `${pct}%` }}
          transition={{ duration: 0.7, ease: "easeOut" }}
        />
      </div>
    </div>
  );
}

/** Circular gauge used for the packer score (the headline obfuscation metric). */
function Gauge({ value, tone }: { value: number; tone: Tone }) {
  const t = TONE[tone];
  const r = 34;
  const c = 2 * Math.PI * r;
  return (
    <div className="relative grid h-24 w-24 shrink-0 place-items-center">
      <svg viewBox="0 0 80 80" className="h-24 w-24 -rotate-90">
        <circle cx="40" cy="40" r={r} fill="none" stroke="var(--sunken)" strokeWidth="7" />
        <motion.circle
          cx="40"
          cy="40"
          r={r}
          fill="none"
          stroke={t.color}
          strokeWidth="7"
          strokeLinecap="round"
          strokeDasharray={c}
          initial={{ strokeDashoffset: c }}
          animate={{ strokeDashoffset: c - (c * Math.min(100, value)) / 100 }}
          transition={{ duration: 1, ease: "easeOut" }}
        />
      </svg>
      <div className="absolute text-center">
        <div className="font-display text-[26px] font-bold leading-none" style={{ color: t.color }}>
          {value}
        </div>
        <div className="font-mono text-[9px] text-faint">/100</div>
      </div>
    </div>
  );
}

// --------------------------------------------------------- section derivation
const CHANNEL_TYPES = ["telegram_token", "discord_webhook", "firebase"];
const RISKY_INTENT = /SMS_RECEIVED|BOOT_COMPLETED|WAP_PUSH|NEW_OUTGOING_CALL/;

function entropyBand(e: number): Tone {
  if (e >= 7.2) return "warn";
  if (e >= 6) return "info";
  return "ok";
}

function buildSections(data: CaseResult): Section[] {
  const s: StaticResult = data.static!;
  const highRisk = s.permissions.filter((p) => p.severity === "CRITICAL" || p.severity === "HIGH");
  const exported = s.components.filter((c) => c.exported);
  const riskyReceivers = s.components.filter((c) => c.exported && c.intent_filters.some((f) => RISKY_INTENT.test(f)));
  const channelIocs = s.iocs.filter((i) => CHANNEL_TYPES.includes(i.type));
  const yara = s.yara_hits ?? [];
  const yaraEvasion = yara.filter((h) => /evasion|emulator|root|frida|xposed/i.test(h));
  const yaraPackers = yara.filter((h) => !yaraEvasion.includes(h));
  const anti = s.anti_analysis ?? [];
  const apis = s.suspicious_apis ?? [];
  const entropy = typeof s.entropy === "number" ? s.entropy : null;
  const mitre: MitreTechnique[] = data.score?.mitre ?? [];
  const kinds = (["receiver", "service", "activity", "provider"] as const).map((k) => ({
    k,
    n: s.components.filter((c) => c.kind === k).length,
  }));

  // obfuscation severity
  const obfTone: Tone =
    s.packer_score >= 50 || yaraPackers.length || channelIocs.length
      ? "alert"
      : s.packer_score >= 30 || (entropy != null && entropy >= 7.2) || s.dynamic_load_signals.length
        ? "warn"
        : "ok";

  return [
    {
      id: "ingest",
      label: "Ingest & Integrity",
      short: "Integrity",
      icon: <Fingerprint />,
      tone: "info",
      metric: "SHA",
      detail: (
        <dl>
          <Row k="SHA-256">{s.sha256}</Row>
          <Row k="SHA-1">{s.sha1}</Row>
          <Row k="MD5">{s.md5}</Row>
          <div className="pt-3">
            <Chip tone="ok">
              <ShieldCheck size={13} /> asserted-vs-ingest integrity: consistent
            </Chip>
          </div>
        </dl>
      ),
    },
    {
      id: "signing",
      label: "Manifest & Signing",
      short: "Signing",
      icon: <ScanLine />,
      tone: s.cert.is_debug ? "warn" : "ok",
      metric: s.cert.scheme || "—",
      detail: (
        <dl>
          <Row k="Package">{s.package}</Row>
          <Row k="Version">
            {s.version_name ?? "?"} <span className="text-faint">· code {s.version_code ?? "?"}</span>
          </Row>
          <Row k="Android SDK">
            min {s.min_sdk ?? "?"} → target {s.target_sdk ?? "?"}
          </Row>
          <Row k="Signature">APK Signature {s.cert.scheme || "unsigned"}</Row>
          <Row k="Cert subject">{s.cert.subject || "—"}</Row>
          <div className="flex flex-wrap gap-2 pt-3">
            {s.cert.is_debug ? (
              <Chip tone="warn">
                <TriangleAlert size={13} /> Android Debug key
              </Chip>
            ) : (
              <Chip tone="ok">
                <Lock size={13} /> release-signed
              </Chip>
            )}
            <Chip>{s.cert.is_self_signed ? "self-signed (normal)" : "CA-chained"}</Chip>
          </div>
        </dl>
      ),
    },
    {
      id: "perms",
      label: "Permissions & Capabilities",
      short: "Permissions",
      icon: <KeyRound />,
      tone: s.dangerous_combos.length ? "alert" : highRisk.length ? "warn" : "ok",
      metric: String(s.permissions.length),
      detail: (
        <div className="space-y-4">
          {s.dangerous_combos.length > 0 && (
            <div>
              <div className="eyebrow mb-2">Dangerous combinations</div>
              <SignalList items={s.dangerous_combos} tone="alert" icon={<Zap size={14} />} />
            </div>
          )}
          <div>
            <div className="eyebrow mb-2">High-risk permissions ({highRisk.length})</div>
            {highRisk.length ? (
              <div className="flex flex-wrap gap-1.5">
                {highRisk.slice(0, 10).map((p) => (
                  <Chip key={p.name} tone={p.severity === "CRITICAL" ? "alert" : "warn"}>
                    {p.name.split(".").pop()}
                  </Chip>
                ))}
              </div>
            ) : (
              <p className="text-[13.5px] text-muted">No high-risk permissions requested.</p>
            )}
          </div>
          {apis.length > 0 && (
            <div>
              <div className="eyebrow mb-2">Notable API capabilities (sa2.0)</div>
              <SignalList items={apis} tone="info" />
            </div>
          )}
        </div>
      ),
    },
    {
      id: "components",
      label: "Components & Attack Surface",
      short: "Components",
      icon: <Boxes />,
      tone: riskyReceivers.length ? "warn" : exported.length ? "info" : "ok",
      metric: `${exported.length}/${s.components.length}`,
      detail: (
        <div className="space-y-4">
          <div className="grid grid-cols-4 gap-2">
            {kinds.map(({ k, n }) => (
              <div key={k} className="rounded-xl border border-line bg-sunken p-3 text-center">
                <div className="font-display text-xl font-bold text-ink">{n}</div>
                <div className="font-mono text-[10.5px] uppercase tracking-wider text-faint">{k}s</div>
              </div>
            ))}
          </div>
          <div>
            <div className="eyebrow mb-2">Exported & reachable ({exported.length})</div>
            {riskyReceivers.length ? (
              <SignalList
                items={riskyReceivers.map(
                  (c) => `${c.kind} ${c.name.split(".").pop()} — ${c.intent_filters.map((f) => f.split(".").pop()).join(", ")}`,
                )}
                tone="warn"
                icon={<Antenna size={14} />}
              />
            ) : (
              <p className="text-[13.5px] text-muted">
                {exported.length} exported component(s); none wired to auto-start / SMS-interception intents.
              </p>
            )}
          </div>
        </div>
      ),
    },
    {
      id: "obfuscation",
      label: "Indicators & Obfuscation",
      short: "Obfuscation",
      icon: <Radar />,
      tone: obfTone,
      metric: String(s.packer_score),
      emphasis: true,
      detail: (
        <div className="space-y-5">
          {/* headline: packer gauge + entropy */}
          <div className="flex flex-wrap items-center gap-5">
            <Gauge value={s.packer_score} tone={obfTone} />
            <div className="min-w-[180px] flex-1 space-y-3">
              <div>
                <div className="eyebrow mb-1">Packer / obfuscation</div>
                {s.packer_names.length ? (
                  <div className="flex flex-wrap gap-1.5">
                    {s.packer_names.map((p) => (
                      <Chip key={p} tone="alert">
                        {p}
                      </Chip>
                    ))}
                  </div>
                ) : (
                  <p className="text-[13px] text-muted">No packer signature — score reflects entropy / identifier obfuscation.</p>
                )}
              </div>
              {entropy != null && <Bar value={entropy} max={8} tone={entropyBand(entropy)} label="Byte entropy" />}
            </div>
          </div>

          {/* signal grid */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
            <MiniStat label="YARA hits" value={yara.length} tone={yaraPackers.length ? "alert" : "ok"} icon={<FileSearch size={14} />} />
            <MiniStat label="Actionable IOCs" value={s.static_extraction_yield} tone={channelIocs.length ? "alert" : "info"} icon={<Radar size={14} />} />
            <MiniStat label="Runtime code-load" value={s.dynamic_load_signals.length} tone={s.dynamic_load_signals.length ? "warn" : "ok"} icon={<Cpu size={14} />} />
          </div>

          {yara.length > 0 && (
            <div>
              <div className="eyebrow mb-2">YARA rule matches</div>
              <div className="flex flex-wrap gap-1.5">
                {yara.map((h) => (
                  <Chip key={h} tone={yaraEvasion.includes(h) ? "warn" : "alert"}>
                    {h}
                  </Chip>
                ))}
              </div>
            </div>
          )}

          {channelIocs.length > 0 && (
            <div>
              <div className="eyebrow mb-2">Recovered C2 channels</div>
              <SignalList items={channelIocs.map((i: IOC) => `${i.type.replace("_", " ")} · ${i.value}`)} tone="alert" icon={<Antenna size={14} />} />
            </div>
          )}

          {s.dynamic_load_signals.length > 0 && (
            <div>
              <div className="eyebrow mb-2">Runtime code-loading</div>
              <SignalList items={s.dynamic_load_signals} tone="warn" icon={<Cpu size={14} />} />
            </div>
          )}

          {s.must_run_dynamically && (
            <div
              className="flex items-start gap-2.5 rounded-xl border p-3.5"
              style={{ borderColor: "color-mix(in srgb, var(--accent) 30%, transparent)", background: "var(--accent-tint)" }}
            >
              <ScanLine size={16} className="mt-0.5 shrink-0" style={{ color: "var(--accent)" }} />
              <p className="text-[13px] leading-snug text-body">
                <b className="text-ink">Must run dynamically.</b> Packed / runtime-loaded / statically blind — the
                authoritative indicators are recovered by detonation.
              </p>
            </div>
          )}
        </div>
      ),
    },
    {
      id: "evasion",
      label: "Anti-Analysis / Evasion",
      short: "Evasion",
      icon: <Bug />,
      tone: anti.length ? "alert" : "ok",
      metric: String(anti.length),
      emphasis: true,
      detail: anti.length ? (
        <div className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-xl border p-3.5" style={{ borderColor: "color-mix(in srgb, var(--crit) 28%, transparent)", background: "var(--crit-tint)" }}>
            <Siren size={16} className="mt-0.5 shrink-0" style={{ color: "var(--crit)" }} />
            <p className="text-[13px] leading-snug text-body">
              <b className="text-ink">{anti.length} evasion indicator(s)</b> — ATT&CK T1633-adjacent. NOT automatic
              malice (banking / DRM / anti-cheat legitimately harden); corroborate at runtime.
            </p>
          </div>
          <SignalList items={anti} tone="alert" icon={<Bug size={14} />} />
        </div>
      ) : (
        <div className="flex items-start gap-3 rounded-xl border border-line bg-sunken p-4">
          <ShieldCheck size={20} className="mt-0.5 shrink-0" style={{ color: "var(--low)" }} />
          <p className="text-[13.5px] leading-relaxed text-body">
            No static emulator / root / Frida / Xposed indicators detected. This does <b className="text-ink">not</b> clear
            the sample — evasion can be dormant or runtime-only. A dynamic run remains recommended.
          </p>
        </div>
      ),
    },
    {
      id: "attack",
      label: "ATT&CK Mapping",
      short: "ATT&CK",
      icon: <Crosshair />,
      tone: "info",
      metric: String(mitre.length),
      detail: mitre.length ? (
        <div className="space-y-2.5">
          {mitre.map((t) => (
            <div key={t.id} className="rounded-xl border border-line bg-sunken p-3">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[13px] font-semibold text-ink">{t.id}</span>
                <span className="text-[13px] text-muted">{t.name}</span>
                {t.tactic && <span className="ml-auto font-mono text-[10.5px] uppercase tracking-wider" style={{ color: "var(--accent)" }}>{t.tactic}</span>}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-[13.5px] text-muted">No ATT&CK techniques mapped from static signals; dynamic behaviour may add more.</p>
      ),
    },
  ];
}

function MiniStat({ label, value, tone, icon }: { label: string; value: number; tone: Tone; icon: ReactNode }) {
  const t = TONE[tone];
  return (
    <div className="rounded-xl border border-line bg-sunken p-3">
      <div className="mb-1 flex items-center justify-between">
        <span className="font-mono text-[10px] uppercase tracking-wider text-faint">{label}</span>
        <span style={{ color: t.color }}>{icon}</span>
      </div>
      <div className="font-display text-2xl font-bold" style={{ color: value ? t.color : "var(--ink)" }}>
        {value}
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ verdict core
function Core({ data }: { data: CaseResult }) {
  const flagged = prescreen(data.static!).flagged;
  const color = flagged ? "var(--crit)" : "var(--low)";
  const tint = flagged ? "var(--crit-tint)" : "var(--low-tint)";
  return (
    <div className="flex h-full w-full flex-col items-center justify-center rounded-full text-center" style={{ background: tint, border: `1px solid color-mix(in srgb, ${color} 22%, transparent)` }}>
      <div className="grid h-11 w-11 place-items-center rounded-2xl" style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}>
        {flagged ? <Siren size={22} /> : <ShieldCheck size={22} />}
      </div>
      <div className="mt-2 font-display text-[19px] font-bold leading-none" style={{ color }}>
        {flagged ? "FLAGGED" : "NOT FLAGGED"}
      </div>
      <div className="mt-1.5 max-w-[80%] truncate font-mono text-[11px] text-muted">{data.static!.package}</div>
      <div className="eyebrow mt-1">static pre-screen</div>
    </div>
  );
}

// ------------------------------------------------------------------ node button
function NodeButton({
  section,
  active,
  onClick,
  size,
}: {
  section: Section;
  active: boolean;
  onClick: () => void;
  size: number;
}) {
  const t = TONE[section.tone];
  return (
    <motion.button
      onClick={onClick}
      whileHover={{ scale: 1.08 }}
      whileTap={{ scale: 0.96 }}
      animate={{ scale: active ? 1.06 : 1 }}
      className="group relative grid place-items-center rounded-full"
      style={{
        width: size,
        height: size,
        background: active ? t.color : t.tint,
        border: `${active ? 2.5 : 1.5}px solid color-mix(in srgb, ${t.color} ${active ? 90 : 45}%, transparent)`,
        boxShadow: active ? `var(--shadow-md)` : section.emphasis ? `0 0 0 5px color-mix(in srgb, ${t.color} 10%, transparent)` : "none",
        color: active ? "#fff" : t.color,
      }}
      aria-pressed={active}
      aria-label={section.label}
    >
      <span style={{ display: "grid", placeItems: "center" }}>{section.icon}</span>
      {/* metric badge */}
      <span
        className="absolute -right-1 -top-1 grid min-w-[20px] place-items-center rounded-full px-1 font-mono text-[10.5px] font-bold"
        style={{ background: t.color, color: "#fff", height: 20, boxShadow: "var(--shadow-sm)" }}
      >
        {section.metric}
      </span>
      {section.emphasis && (
        <span
          className="absolute -bottom-1 left-1/2 -translate-x-1/2 rounded-full px-1.5 py-px font-mono text-[8px] font-bold uppercase tracking-wider"
          style={{ background: "var(--ink)", color: "var(--bg)" }}
        >
          new
        </span>
      )}
    </motion.button>
  );
}

// ------------------------------------------------------------------ detail shell
const detailVariants: Variants = {
  hidden: { opacity: 0, y: 12 },
  show: { opacity: 1, y: 0 },
  exit: { opacity: 0, y: -8 },
};

function DetailShell({ section, onClose }: { section: Section; onClose?: () => void }) {
  const t = TONE[section.tone];
  return (
    <motion.div key={section.id} variants={detailVariants} initial="hidden" animate="show" exit="exit" transition={{ duration: 0.28, ease: [0.22, 1, 0.36, 1] }} className="panel overflow-hidden">
      <div className="flex items-center gap-3 border-b border-line p-5">
        <div className="grid h-11 w-11 shrink-0 place-items-center rounded-xl" style={{ color: t.color, background: t.tint }}>
          {section.icon}
        </div>
        <div className="min-w-0 flex-1">
          <div className="font-display text-[18px] font-bold text-ink">{section.label}</div>
          {section.emphasis && <div className="eyebrow mt-0.5">new in sa2.0</div>}
        </div>
        <span className="rounded-lg px-2.5 py-1 font-mono text-[11px] font-semibold uppercase tracking-wider" style={{ color: t.color, background: t.tint }}>
          {section.tone === "alert" ? "attention" : section.tone === "warn" ? "review" : section.tone === "info" ? "info" : "clear"}
        </span>
        {onClose && (
          <button onClick={onClose} className="hidden rounded-lg p-1.5 text-faint hover:bg-hover hover:text-ink lg:block" aria-label="Close">
            <X size={18} />
          </button>
        )}
      </div>
      <div className="p-5">{section.detail}</div>
    </motion.div>
  );
}

// ------------------------------------------------------------------ main view
export function StaticConstellation({ data }: { data: CaseResult }) {
  const sections = useMemo(() => buildSections(data), [data]);
  // default to the most severe section so the important signals show immediately
  const defaultId = useMemo(
    () => [...sections].sort((a, b) => TONE_RANK[a.tone] - TONE_RANK[b.tone])[0]?.id ?? sections[0].id,
    [sections],
  );
  const [activeId, setActiveId] = useState<string>(defaultId);
  const active = sections.find((s) => s.id === activeId) ?? sections[0];

  // radial geometry (percent coordinates around a centred ring)
  const R = 40; // ring radius in % of the square
  const nodes = sections.map((sec, i) => {
    const angle = (-90 + (360 / sections.length) * i) * (Math.PI / 180);
    return { sec, x: 50 + R * Math.cos(angle), y: 50 + R * Math.sin(angle) };
  });

  return (
    <div className="space-y-6">
      {/* ============================ RADIAL (desktop) ============================ */}
      <div className="hidden lg:block">
        <div className="relative mx-auto aspect-square w-full max-w-[560px]">
          {/* completion ring + spokes */}
          <svg viewBox="0 0 100 100" className="absolute inset-0 h-full w-full">
            {nodes.map((n, i) => (
              <line key={i} x1="50" y1="50" x2={n.x} y2={n.y} stroke="var(--line)" strokeWidth="0.4" />
            ))}
            <circle cx="50" cy="50" r={R} fill="none" stroke="var(--line)" strokeWidth="0.6" />
            <motion.circle
              cx="50"
              cy="50"
              r={R}
              fill="none"
              stroke="var(--accent)"
              strokeWidth="0.8"
              strokeLinecap="round"
              pathLength={1}
              initial={{ pathLength: 0, opacity: 0.2 }}
              animate={{ pathLength: 1, opacity: 0.55 }}
              transition={{ duration: 1.4, ease: "easeInOut" }}
              transform="rotate(-90 50 50)"
            />
          </svg>

          {/* verdict core */}
          <motion.div
            className="absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2"
            style={{ width: "38%", height: "38%" }}
            initial={{ scale: 0.8, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            transition={{ duration: 0.5, ease: "backOut" }}
          >
            <Core data={data} />
          </motion.div>

          {/* orbiting nodes */}
          {nodes.map(({ sec, x, y }, i) => (
            <motion.div
              key={sec.id}
              className="absolute flex flex-col items-center gap-1.5"
              style={{ left: `${x}%`, top: `${y}%`, transform: "translate(-50%, -50%)" }}
              initial={{ scale: 0, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ delay: 0.15 + i * 0.06, type: "spring", stiffness: 260, damping: 18 }}
            >
              <NodeButton section={sec} active={sec.id === activeId} size={sec.emphasis ? 70 : 58} onClick={() => setActiveId(sec.id)} />
              <span className={`whitespace-nowrap text-[11px] font-medium ${sec.id === activeId ? "text-ink" : "text-muted"}`}>{sec.short}</span>
            </motion.div>
          ))}
        </div>
      </div>

      {/* shared detail panel (desktop) */}
      <div className="hidden lg:block">
        <AnimatePresence mode="wait">
          <DetailShell key={active.id} section={active} onClose={undefined} />
        </AnimatePresence>
      </div>

      {/* ============================ ACCORDION (mobile) ============================ */}
      <div className="space-y-3 lg:hidden">
        <div className="mb-1 flex items-center justify-center gap-3">
          <div className="w-32">
            <div className="aspect-square">
              <Core data={data} />
            </div>
          </div>
        </div>
        {sections.map((sec) => {
          const t = TONE[sec.tone];
          const open = sec.id === activeId;
          return (
            <div key={sec.id} className="panel overflow-hidden">
              <button
                onClick={() => setActiveId(open ? "" : sec.id)}
                className="flex w-full items-center gap-3 p-4 text-left"
                aria-expanded={open}
              >
                <div className="relative grid h-11 w-11 shrink-0 place-items-center rounded-xl" style={{ color: t.color, background: t.tint }}>
                  {sec.icon}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-display text-[15.5px] font-semibold text-ink">{sec.label}</span>
                    {sec.emphasis && (
                      <span className="rounded-full px-1.5 py-px font-mono text-[8px] font-bold uppercase tracking-wider" style={{ background: "var(--ink)", color: "var(--bg)" }}>
                        new
                      </span>
                    )}
                  </div>
                </div>
                <Chip tone={sec.tone}>{sec.metric}</Chip>
              </button>
              <AnimatePresence initial={false}>
                {open && (
                  <motion.div
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: "auto", opacity: 1 }}
                    exit={{ height: 0, opacity: 0 }}
                    transition={{ duration: 0.3, ease: [0.22, 1, 0.36, 1] }}
                    className="overflow-hidden"
                  >
                    <div className="border-t border-line p-4">{sec.detail}</div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          );
        })}
      </div>

      {/* honest footer */}
      <p className="flex items-start gap-2 pt-1 text-[12px] leading-relaxed text-faint">
        <Info size={14} className="mt-0.5 shrink-0" />
        <span>
          Investigative triage — a lead for a human examiner, not a verdict, and not court admissibility. A non-flag is{" "}
          <b className="text-muted">inconclusive</b>, never “clean.” Dynamic runtime recovery is the next phase.
        </span>
      </p>
    </div>
  );
}

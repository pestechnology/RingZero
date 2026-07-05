import type { ReactNode } from "react";
import {
  ShieldCheck,
  Siren,
  ArrowRight,
  Info,
  KeyRound,
  Boxes,
  Radar,
  Binary,
  Fingerprint,
  Crosshair,
  ScrollText,
  ChevronDown,
  ChevronRight,
  Antenna,
  Waypoints,
  Network,
  Database,
  Hash,
  Eye,
  Zap,
  Lock,
  TriangleAlert,
  Cpu,
  FileSearch,
  SearchCode,
  Search,
  ShieldAlert,
  AlertCircle,
  Package,
} from "lucide-react";
import type { CaseResult, StaticResult, Component, IOC, MitreTechnique, ComponentKind, Severity } from "@/lib/types";
import { SEVERITY_RANK } from "@/lib/types";
import { prescreen, BENCHMARK_NOTE } from "@/lib/prescreen";
import { SeverityBadge, SeverityDot, Chip, StatTile, Meter, KeyVal, sevColor } from "./primitives";

// ============================================================ findings model ==
type Finding = { sev: Severity | "INFO"; title: string; detail?: string };

const RISKY_ACTIONS: Record<string, { label: string; sev: Severity }> = {
  "android.provider.Telephony.SMS_RECEIVED": { label: "intercepts incoming SMS", sev: "HIGH" },
  "android.provider.Telephony.WAP_PUSH_RECEIVED": { label: "intercepts WAP-push messages", sev: "HIGH" },
  "android.intent.action.NEW_OUTGOING_CALL": { label: "intercepts outgoing calls", sev: "HIGH" },
  "android.intent.action.BOOT_COMPLETED": { label: "auto-starts on boot", sev: "MEDIUM" },
  "android.intent.action.QUICKBOOT_POWERON": { label: "auto-starts on boot", sev: "MEDIUM" },
};

const CHANNEL_LABEL: Record<string, string> = {
  telegram_token: "Telegram bot token",
  discord_webhook: "Discord webhook",
  firebase: "Firebase endpoint",
};

/** Turn the raw static result into a short, prioritised, human-readable finding list. */
function deriveFindings(s: StaticResult): Finding[] {
  const out: Finding[] = [];

  for (const c of s.dangerous_combos) out.push({ sev: "CRITICAL", title: c });

  for (const comp of s.components) {
    if (!comp.exported) continue;
    const hits = comp.intent_filters.map((f) => RISKY_ACTIONS[f]).filter(Boolean);
    if (hits.length) {
      const worst = [...hits].sort((a, b) => SEVERITY_RANK[a.sev] - SEVERITY_RANK[b.sev])[0];
      out.push({ sev: worst.sev, title: `Exported ${comp.kind} ${worst.label}`, detail: comp.name });
    }
  }

  for (const i of s.iocs) {
    if (CHANNEL_LABEL[i.type])
      out.push({ sev: "HIGH", title: `Recovered ${CHANNEL_LABEL[i.type]}`, detail: i.value });
  }

  if (s.packer_score >= 50 || s.packer_names.length)
    out.push({
      sev: "MEDIUM",
      title: s.packer_names.length ? `Packed with ${s.packer_names.join(", ")}` : "Obfuscated / packed",
      detail: "Static indicators are likely encrypted, recover them at runtime.",
    });

  if (s.dynamic_load_signals.length)
    out.push({
      sev: "MEDIUM",
      title: "Loads code at runtime",
      detail: s.dynamic_load_signals.slice(0, 2).join(" · "),
    });

  if (s.cert.is_debug)
    out.push({
      sev: "LOW",
      title: "Signed with the Android Debug key",
      detail: "Consistent with a repackaged or side-loaded build (informational).",
    });

  if (s.abi_supported === false)
    out.push({
      sev: "LOW",
      title: "Native payload targets other ABIs",
      detail: `Ships for ${s.native_abis.join(", ")}, may not fully detonate in the sandbox.`,
    });

  const rank = (f: Finding) => (f.sev === "INFO" ? 9 : SEVERITY_RANK[f.sev as Severity]);
  out.sort((a, b) => rank(a) - rank(b));
  return out;
}

// =============================================================== verdict top ==
export function VerdictBanner({ data }: { data: CaseResult }) {
  const s = data.static!;
  const pre = prescreen(s);
  const flagged = pre.flagged;
  
  const allFindings = deriveFindings(s);
  const redFlags = allFindings.filter(f => f.sev === "CRITICAL" || f.sev === "HIGH");

  return (
    <div className="flex flex-col gap-5">
      {/* Target Profile Card */}
      <div className="panel overflow-hidden border border-line bg-white shadow-sm">
        <div className="p-7 sm:p-8">
          <div className="mb-6 flex flex-wrap items-center justify-between gap-4">
             <div className="flex items-center gap-3">
               <div className="grid h-10 w-10 shrink-0 place-items-center rounded-xl bg-[color:var(--accent-tint)] text-[color:var(--accent)]">
                 <SearchCode size={20} />
               </div>
               <div>
                 <div className="eyebrow tracking-[1.5px] text-[color:var(--accent)]/80">TARGET PROFILE</div>
                 <div className="font-mono text-[11.5px] text-muted">CASE {data.case_id}</div>
               </div>
             </div>
             <div className="flex items-center gap-2">
               <span className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-mono text-[11.5px] font-bold tracking-wide ${flagged ? "bg-[color:var(--crit-tint)] text-crit ring-1 ring-[color:color-mix(in_srgb,var(--crit)_30%,transparent)]" : "bg-[color:var(--low-tint)] text-low ring-1 ring-[color:color-mix(in_srgb,var(--low)_30%,transparent)]"}`}>
                 {flagged ? <><Siren size={14} className="animate-pulse" /> INVESTIGATIVE PRIORITY: CRITICAL</> : <><Search size={14} /> PRIORITY: PENDING DETONATION</>}
               </span>
             </div>
          </div>

          <h1 className="font-display text-[2.4rem] font-bold leading-tight tracking-tight text-ink">
            {s.app_label ?? s.package}
          </h1>
          
          <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:gap-6">
            <div className="flex items-center gap-2">
              <Package size={16} className="text-faint" />
              <span className="font-mono text-[14px] text-muted">{s.package}</span>
            </div>
            <div className="hidden h-1 w-1 rounded-full bg-line sm:block" />
            <div className="flex items-center gap-2">
              <Binary size={16} className="text-faint" />
              <span className="font-mono text-[14px] text-muted">v{s.version_name ?? "?"} (code {s.version_code ?? "?"})</span>
            </div>
          </div>
          
          {s.cert.is_debug && s.app_label && (
             <div className="mt-7 flex items-start gap-3 rounded-xl border border-[color:color-mix(in_srgb,var(--warn)_30%,transparent)] bg-[color:var(--warn-tint)] p-5">
                <ShieldAlert size={18} className="mt-0.5 shrink-0 text-warn" />
                <div>
                   <div className="font-semibold text-warn">Potential Identity Spoofing Detected</div>
                   <p className="mt-1 text-[13.5px] leading-relaxed text-warn/90">
                     {s.ai_summary ? (
                       <span className="font-medium">{s.ai_summary}</span>
                     ) : (
                       <>This application claims to be <b>{s.app_label}</b>, but it is signed with an unverified Android Debug Key rather than a legitimate corporate certificate. This is a strong indicator of a repackaged or phishing application.</>
                     )}
                   </p>
                </div>
             </div>
          )}
        </div>
      </div>

      {/* Red Flags & Action Card */}
      <div className={`panel overflow-hidden border shadow-sm ${flagged ? "border-[color:color-mix(in_srgb,var(--crit)_40%,transparent)] bg-[color:var(--crit-tint)]/10" : "border-line bg-sunken"}`}>
        <div className="p-7 sm:p-8">
           <div className="flex items-center gap-4 mb-6">
              <div className={`grid h-12 w-12 shrink-0 place-items-center rounded-2xl ${flagged ? "bg-[color:var(--crit-tint)] text-crit" : "bg-[color:var(--med-tint)] text-med"}`}>
                 {flagged ? <Siren size={24} strokeWidth={2.5} /> : <AlertCircle size={24} strokeWidth={2.5} />}
              </div>
              <h2 className={`font-display text-[1.45rem] font-bold tracking-tight ${flagged ? "text-crit" : "text-ink"}`}>
                {flagged ? "Critical Red Flags Found" : "Static Signals Inconclusive"}
              </h2>
           </div>

           {s.ai_summary && !s.cert.is_debug ? (
             <div className="mb-8 rounded-xl border border-[color:color-mix(in_srgb,var(--accent)_20%,transparent)] bg-[color:var(--accent-tint)]/20 p-5">
               <div className="flex items-center gap-2 mb-2">
                 <SearchCode size={16} className="text-[color:var(--accent)]" />
                 <span className="font-semibold text-[color:var(--accent-strong)]">AI Investigator Summary</span>
               </div>
               <p className="text-[14.5px] leading-relaxed text-body">{s.ai_summary}</p>
             </div>
           ) : null}

           {redFlags.length > 0 ? (
             <ul className="mb-8 space-y-4">
               {redFlags.map((flag, idx) => (
                 <li key={idx} className="flex items-start gap-3">
                   <div className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-crit" />
                   <div>
                     <span className="font-bold text-ink">{flag.title}</span>
                     {flag.detail && <span className="ml-2 font-mono text-[13px] text-muted leading-relaxed">- {flag.detail}</span>}
                   </div>
                 </li>
               ))}
             </ul>
           ) : (
             !s.ai_summary && (
               <p className="mb-8 text-[14.5px] leading-relaxed text-body">
                 No overt malicious capabilities or named C2 channels were found in the static manifest. However, modern malware frequently encrypts or dynamically loads its payloads at runtime to evade static detection.
               </p>
             )
           )}

        </div>
      </div>
    </div>
  );
}

// ================================================================= key facts ==
function KeyFacts({ s }: { s: StaticResult }) {
  const hi = s.permissions.filter((p) => p.severity === "CRITICAL" || p.severity === "HIGH").length;
  const exported = s.components.filter((c) => c.exported).length;
  const channels = s.iocs.filter((i) => CHANNEL_LABEL[i.type]).length;
  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      <StatTile
        label="Permissions"
        value={s.permissions.length}
        sub={hi ? `${hi} high-risk requested` : "none high-risk"}
        icon={<KeyRound size={16} />}
        token={hi ? "high" : undefined}
      />
      <StatTile
        label="Components"
        value={s.components.length}
        sub={`${exported} exported to other apps`}
        icon={<Boxes size={16} />}
        token={exported ? "med" : undefined}
      />
      <StatTile
        label="Indicators"
        value={s.static_extraction_yield}
        sub={channels ? `${channels} named C2 channel` : "actionable leads"}
        icon={<Radar size={16} />}
        token={channels ? "crit" : undefined}
      />
      <StatTile
        label="Obfuscation"
        value={`${s.packer_score}`}
        sub={s.must_run_dynamically ? "must run dynamically" : s.packer_names[0] ?? "no packer detected"}
        icon={<Binary size={16} />}
        token={s.packer_score >= 50 ? "med" : undefined}
      />
    </div>
  );
}

// ================================================================== findings ==
function FindingsPanel({ s }: { s: StaticResult }) {
  const findings = deriveFindings(s);
  const flagged = prescreen(s).flagged;
  return (
    <div className="panel p-7 sm:p-8">
      <div className="mb-1 flex items-center gap-3">
        <h2 className="font-display text-[1.5rem] font-bold text-ink">What the scan surfaced</h2>
      </div>
      <p className="mb-6 text-[15px] text-muted">
        The static signals worth an examiner’s attention, most serious first. Capability, not proof of use.
      </p>

      {findings.length === 0 ? (
        <div className="flex items-start gap-3 rounded-2xl border border-line bg-sunken p-5">
          <ShieldCheck size={22} className="mt-0.5 shrink-0 text-low" />
          <p className="text-[15px] leading-relaxed text-body">
            No high-signal static findings. That does <b className="text-ink">not</b> clear the sample -
            static analysis is blind to dormant, encrypted, and runtime-loaded behaviour. Recommend a
            dynamic run before drawing any conclusion.
          </p>
        </div>
      ) : (
        <ul className="divide-y divide-[color:var(--line)]">
          {findings.map((f, i) => (
            <li key={i} className="flex items-start gap-4 py-4 first:pt-0 last:pb-0">
              <span className="mt-1.5">
                {f.sev === "INFO" ? <SeverityDot level="INCONCLUSIVE" /> : <SeverityDot level={f.sev} size={11} />}
              </span>
              <div className="min-w-0 flex-1">
                <div className="text-[16px] font-semibold leading-snug text-ink">{f.title}</div>
                {f.detail && <div className="mt-0.5 break-words font-mono text-[13px] text-muted">{f.detail}</div>}
              </div>
              {f.sev !== "INFO" && <SeverityBadge level={f.sev} size="sm" />}
            </li>
          ))}
        </ul>
      )}

      {flagged ? (
        <div className="mt-6 flex items-start gap-2.5 rounded-2xl border border-[color:color-mix(in_srgb,var(--clay)_28%,transparent)] bg-[color:var(--clay-tint)] p-4">
          <ArrowRight size={17} className="mt-0.5 shrink-0 text-clay" />
          <p className="text-[14.5px] leading-relaxed text-body">
            These are grounds to <b className="text-ink">detonate</b> the sample, dynamic analysis (next
            phase) recovers the live behaviour and the authoritative C2 endpoint.
          </p>
        </div>
      ) : findings.length > 0 ? (
        <div className="mt-6 flex items-start gap-2.5 rounded-2xl border border-line bg-sunken p-4">
          <Info size={17} className="mt-0.5 shrink-0 text-faint" />
          <p className="text-[14.5px] leading-relaxed text-body">
            None of these fired the pre-screen flag, but static analysis can’t confirm intent, a
            dynamic run is still recommended before drawing a conclusion.
          </p>
        </div>
      ) : null}
    </div>
  );
}

// ============================================================ detail wrapper ==
function DetailSection({
  icon,
  title,
  desc,
  meta,
  defaultOpen = false,
  children,
}: {
  icon: ReactNode;
  title: string;
  desc?: string;
  meta?: ReactNode;
  defaultOpen?: boolean;
  children: ReactNode;
}) {
  return (
    <details open={defaultOpen} className="panel group overflow-hidden">
      <summary className="flex cursor-pointer select-none items-center gap-4 p-6">
        <div className="grid h-11 w-11 shrink-0 place-items-center rounded-xl border border-line bg-sunken text-[color:var(--accent)]">
          {icon}
        </div>
        <div className="min-w-0 flex-1">
          <div className="font-display text-[1.15rem] font-semibold text-ink">{title}</div>
          {desc && <div className="mt-0.5 text-[13.5px] text-muted">{desc}</div>}
        </div>
        {meta}
        <ChevronDown size={20} className="shrink-0 text-faint transition-transform group-open:rotate-180" />
      </summary>
      <div className="border-t border-line p-6">{children}</div>
    </details>
  );
}

// ------------------------------------------------------------- permissions ---
export function PermissionsDetail({ s }: { s: StaticResult }) {
  const bySev: Record<string, typeof s.permissions> = {
    CRITICAL: [], HIGH: [], MEDIUM: [], LOW: [], INFO: [], UNKNOWN: []
  };
  
  for (const p of s.permissions) {
    const sev = p.severity || "UNKNOWN";
    if (bySev[sev]) bySev[sev].push(p);
    else bySev.UNKNOWN.push(p);
  }

  const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"];
  const leaf = (n: string) => n.split(".").pop() ?? n;

  const SEV_STYLES: Record<string, { bg: string; text: string; count: string }> = {
    CRITICAL: { bg: "bg-crit border-crit", text: "text-white", count: "text-white/80" },
    HIGH: { bg: "bg-high border-high", text: "text-white", count: "text-white/80" },
    MEDIUM: { bg: "bg-med border-med", text: "text-white", count: "text-white/80" },
    LOW: { bg: "bg-low border-low", text: "text-white", count: "text-white/80" },
    INFO: { bg: "bg-sunken border-line", text: "text-ink", count: "text-muted" },
    UNKNOWN: { bg: "bg-sunken border-line", text: "text-ink", count: "text-muted" },
  };

  return (
    <div className="flex flex-col gap-6">
      {order.map((sev) => {
        const perms = bySev[sev];
        if (!perms || perms.length === 0) return null;
        
        const style = SEV_STYLES[sev];

        return (
          <div key={sev} className="overflow-hidden rounded-2xl border border-line bg-[color:var(--panel)] shadow-sm">
            <div className={`flex items-center gap-3 border-b px-5 py-3.5 ${style.bg}`}>
               <h3 className={`font-display text-[15.5px] font-bold tracking-wide uppercase ${style.text}`}>
                 {sev === "INFO" || sev === "UNKNOWN" ? "INFORMATIONAL" : `${sev} RISK`}
               </h3>
               <span className={`ml-auto font-mono text-[12px] font-medium ${style.count}`}>{perms.length} requested</span>
            </div>
            <div className="divide-y divide-[color:var(--line)]">
              {perms.map((p) => (
                <div key={p.name} className="flex flex-col gap-1.5 px-5 py-4 transition-colors hover:bg-[color:color-mix(in_srgb,var(--ink)_2%,transparent)] sm:flex-row sm:items-start sm:justify-between">
                  <div className="min-w-0">
                    <div className="break-all font-mono text-[13.5px] font-bold text-ink">{leaf(p.name)}</div>
                    {p.name !== leaf(p.name) && (
                      <div className="mt-1 break-all font-mono text-[11.5px] text-faint">{p.name}</div>
                    )}
                  </div>
                  {p.category && (
                    <div className="shrink-0 font-mono text-[11px] text-muted sm:text-right mt-1 sm:mt-0">
                      {p.category}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}

// --------------------------------------------------------------- components ---
const KIND_ICON: Record<ComponentKind, ReactNode> = {
  activity: <Eye size={15} />,
  service: <Waypoints size={15} />,
  receiver: <Antenna size={15} />,
  provider: <Database size={15} />,
};

export function ComponentsDetail({ s }: { s: StaticResult }) {
  const kinds: ComponentKind[] = ["receiver", "service", "activity", "provider"];
  return (
    <div className="flex flex-col gap-6">
      {kinds.map((kind) => {
        const group = s.components.filter((c) => c.kind === kind);
        if (!group.length) return null;
        return (
          <div key={kind} className="overflow-hidden rounded-2xl border border-line bg-[color:var(--panel)] shadow-sm">
            <div className="flex items-center justify-between border-b border-line px-5 py-4" style={{ backgroundColor: "color-mix(in srgb, var(--ink) 3%, var(--panel))" }}>
              <div className="flex items-center gap-2">
                <span className="text-faint">{KIND_ICON[kind]}</span>
                <h3 className="font-display text-[15.5px] font-bold tracking-wide text-ink capitalize">{kind}s</h3>
              </div>
              <span className="font-mono text-[12.5px] text-muted">{group.length} total</span>
            </div>
            <div className="divide-y divide-[color:var(--line)]">
              {group.map((c) => {
                const risky = c.intent_filters.filter((f) => RISKY_ACTIONS[f]);
                return (
                  <div key={c.name} className="flex items-start justify-between gap-4 px-5 py-4 transition-colors hover:bg-[color:color-mix(in_srgb,var(--ink)_2%,transparent)]">
                    <div className="min-w-0">
                      <div className="truncate font-mono text-[13.5px] font-bold text-ink" title={c.name}>
                        {c.name.split(".").pop()}
                      </div>
                      <div className="mt-1 truncate font-mono text-[11.5px] text-faint" title={c.name}>{c.name}</div>
                      {c.intent_filters.length > 0 && (
                        <div className="mt-2.5 flex flex-wrap gap-1.5">
                          {c.intent_filters.map((f) => {
                            const meta = RISKY_ACTIONS[f];
                            return (
                              <span
                                key={f}
                                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] ${
                                  meta ? "bg-[color:var(--crit-tint)] text-crit border-[color:color-mix(in_srgb,var(--crit)_30%,transparent)]" : "bg-sunken text-muted border-transparent"
                                }`}
                                title={f}
                              >
                                {meta ? (<><Zap size={11} /> {meta.label}</>) : f.split(".").pop()}
                              </span>
                            );
                          })}
                        </div>
                      )}
                    </div>
                    {c.exported ? (
                      <Chip tone={risky.length ? "danger" : "neutral"} className="shrink-0 mt-0.5">exported</Chip>
                    ) : (
                      <span className="shrink-0 mt-1 font-mono text-[11.5px] text-faint">internal</span>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        );
      })}
    </div>
  );
}

// --------------------------------------------------------------- indicators ---
const IOC_META: Record<string, { label: string; icon: ReactNode; channel?: boolean; cred?: boolean }> = {
  telegram_token: { label: "Telegram bot token", icon: <Antenna size={14} />, channel: true },
  discord_webhook: { label: "Discord webhook", icon: <Antenna size={14} />, channel: true },
  firebase: { label: "Firebase endpoint", icon: <Database size={14} />, channel: true },
  jwt: { label: "JWT", icon: <KeyRound size={14} />, cred: true },
  apikey: { label: "API key", icon: <KeyRound size={14} />, cred: true },
  phone: { label: "Phone", icon: <Hash size={14} /> },
  email: { label: "Email", icon: <Hash size={14} /> },
  domain: { label: "Domain", icon: <Network size={14} /> },
  url: { label: "URL", icon: <Waypoints size={14} /> },
  ipv4: { label: "IPv4", icon: <Network size={14} /> },
  ipv6: { label: "IPv6", icon: <Network size={14} /> },
  wallet_btc: { label: "BTC wallet", icon: <Hash size={14} /> },
  wallet_eth: { label: "ETH wallet", icon: <Hash size={14} /> },
  base64: { label: "Base64 blob", icon: <Binary size={14} /> },
};
const iocMeta = (t: string) => IOC_META[t] ?? { label: t, icon: <Hash size={14} /> };
const TYPE_CAP = 10;
function typeRank(t: string): number {
  const m = iocMeta(t);
  if (m.channel) return 0;
  if (m.cred) return 1;
  if (t === "base64") return 5;
  if (t.startsWith("wallet")) return 4;
  return 2;
}

function IocGroup({ type, items }: { type: string; items: IOC[] }) {
  const m = iocMeta(type);
  const noise = type === "base64";
  const open = m.channel || m.cred || (!noise && items.length <= 4);
  const shown = items.slice(0, TYPE_CAP);
  return (
    <details open={open} className="group overflow-hidden rounded-xl border border-line">
      <summary className={`flex cursor-pointer select-none items-center gap-3 px-4 py-3 ${m.channel ? "bg-[color:var(--crit-tint)]" : "bg-sunken"}`}>
        <span className={m.channel ? "text-crit" : "text-faint"}>{m.icon}</span>
        <span className={`font-mono text-[13.5px] font-medium ${m.channel ? "text-crit" : "text-ink"}`}>{m.label}</span>
        {m.channel && (
          <span className="rounded border border-[color:color-mix(in_srgb,var(--crit)_34%,transparent)] px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-crit">
            C2 channel
          </span>
        )}
        <span className="ml-auto font-mono text-[12.5px] text-faint">{items.length}</span>
        <ChevronRight size={15} className="text-faint transition-transform group-open:rotate-90" />
      </summary>
      <div className="overflow-x-auto scroll-thin border-t border-line">
        <table className={`w-full min-w-[540px] text-left text-[13px] ${noise ? "opacity-60" : ""}`}>
          <tbody>
            {shown.map((i, idx) => (
              <tr key={idx} className="border-b border-line last:border-b-0">
                <td className="max-w-[46%] px-4 py-2.5 align-top">
                  <span className="break-all font-mono text-ink">{i.value}</span>
                  {i.decoded_from && (
                    <span className="ml-2 rounded bg-sunken px-1 py-0.5 font-mono text-[10px] text-faint">
                      decoded ← {i.decoded_from}
                    </span>
                  )}
                </td>
                <td className="px-4 py-2.5 align-top font-mono text-[11.5px] text-muted">{i.provenance}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {items.length > TYPE_CAP && (
          <div className="border-t border-line px-4 py-2.5 font-mono text-[11.5px] text-faint">
            + {items.length - TYPE_CAP} more not shown
          </div>
        )}
      </div>
    </details>
  );
}

export function IndicatorsDetail({ s }: { s: StaticResult }) {
  const groups = new Map<string, IOC[]>();
  for (const i of s.iocs) {
    if (!groups.has(i.type)) groups.set(i.type, []);
    groups.get(i.type)!.push(i);
  }
  const types = [...groups.keys()].sort(
    (a, b) => typeRank(a) - typeRank(b) || groups.get(b)!.length - groups.get(a)!.length,
  );
  if (!s.iocs.length)
    return <p className="text-[14px] text-muted">No plaintext indicators recovered, indicators may be encrypted or resolved at runtime.</p>;
  return (
    <div className="space-y-2.5">
      <p className="mb-3 text-[13.5px] leading-relaxed text-muted">
        A deliberately broad net for a human examiner to triage, {s.static_extraction_yield} actionable of{" "}
        {s.iocs.length} raw candidates. Named C2 channels are the highest-value leads.
      </p>
      {types.map((t) => (
        <IocGroup key={t} type={t} items={groups.get(t)!} />
      ))}
      {s.yara_hits.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 pt-2">
          <span className="eyebrow">YARA</span>
          {s.yara_hits.map((y) => (
            <Chip key={y} tone="warn"><FileSearch size={12} /> {y}</Chip>
          ))}
        </div>
      )}
    </div>
  );
}

export function SectionBox({ title, children }: { title: string, children: React.ReactNode }) {
  return (
    <div className="overflow-hidden rounded-2xl border border-line bg-[color:var(--panel)] shadow-sm">
      <div className="border-b border-line px-5 py-4" style={{ backgroundColor: "color-mix(in srgb, var(--ink) 3%, var(--panel))" }}>
        <h3 className="font-display text-[15.5px] font-bold tracking-wide text-ink">{title}</h3>
      </div>
      <div className="divide-y divide-[color:var(--line)]">
        {children}
      </div>
    </div>
  );
}

export function SectionRow({ label, value, mono = true }: { label: string, value: React.ReactNode, mono?: boolean }) {
  return (
    <div className="flex flex-col gap-1.5 px-5 py-4 transition-colors hover:bg-[color:color-mix(in_srgb,var(--ink)_2%,transparent)] sm:flex-row sm:items-start sm:gap-5">
      <span className="shrink-0 text-[14.5px] font-semibold text-ink/80 sm:w-1/3 sm:pt-0.5">{label}</span>
      <span className={`break-all text-[14.5px] text-ink w-full ${mono ? 'font-mono' : ''}`}>
        {value}
      </span>
    </div>
  );
}

// ------------------------------------------------------- signing + integrity ---
export function IntegrityDetail({ s }: { s: StaticResult }) {
  return (
    <div className="flex flex-col gap-6">
      <SectionBox title="Cryptographic Hashes">
        <SectionRow label="MD5" value={s.md5} />
        <SectionRow label="SHA-1" value={s.sha1} />
        <SectionRow label="SHA-256" value={<span className="font-semibold text-ink">{s.sha256}</span>} />
      </SectionBox>
    </div>
  );
}

export function ManifestDetail({ s }: { s: StaticResult }) {

  const formatDN = (dn: string | undefined) => {
    if (!dn || dn === "-" || dn === "?") return <span className="text-faint">-</span>;
    return (
      <div className="flex flex-col gap-3 sm:gap-2">
        {dn.split(", ").map((part, i) => {
          const splitIdx = part.indexOf(": ");
          if (splitIdx === -1) return <div key={i} className="font-mono text-[13.5px] text-ink">{part}</div>;
          const k = part.slice(0, splitIdx);
          const v = part.slice(splitIdx + 2);
          return (
            <div key={i} className="flex flex-col sm:flex-row sm:items-baseline sm:gap-3">
              <span className="shrink-0 sm:w-40 font-mono text-[11px] uppercase tracking-wider text-muted">{k}</span>
              <span className="font-mono text-[13.5px] text-ink">{v}</span>
            </div>
          );
        })}
      </div>
    );
  };

  return (
    <div className="flex flex-col gap-6">
      <SectionBox title="Application Identity">
        <SectionRow label="App Label" value={s.app_label ?? "-"} mono={false} />
        <SectionRow label="Package Name" value={s.package} />
        <SectionRow label="Version" value={<>{s.version_name} <span className="text-faint">(code {s.version_code})</span></>} mono={false} />
        <SectionRow label="SDK Compatibility" value={<>min {s.min_sdk} → target {s.target_sdk}</>} mono={false} />
        {s.native_abis.length > 0 && (
          <SectionRow label="Native ABIs" value={<div className="flex items-center gap-1.5"><Cpu size={14} className="text-faint"/> {s.native_abis.join(", ")}</div>} mono={false} />
        )}
      </SectionBox>

      <SectionBox title="Signing Certificate">
        <SectionRow 
          label="Status" 
          value={
            <div className="flex flex-wrap gap-2">
              {s.cert.is_debug ? (
                <span className="inline-flex items-center gap-1 rounded bg-[color:var(--warn-tint)] px-2 py-0.5 text-[12px] font-medium text-warn"><TriangleAlert size={13} /> Android Debug Key</span>
              ) : (
                <span className="inline-flex items-center gap-1 rounded bg-[color:var(--low-tint)] px-2 py-0.5 text-[12px] font-medium text-low"><Lock size={13} /> Release Signed</span>
              )}
              <span className="inline-flex items-center gap-1 rounded border border-line bg-sunken px-2 py-0.5 text-[12px] font-medium text-muted">
                {s.cert.is_self_signed ? "Self-signed (normal)" : "CA-chained"}
              </span>
            </div>
          } 
          mono={false} 
        />
        <SectionRow label="Scheme" value={`APK Signature ${s.cert.scheme}`} />
        <SectionRow label="Subject" value={formatDN(s.cert.subject)} mono={false} />
        <SectionRow label="Issuer" value={formatDN(s.cert.issuer)} mono={false} />
        <SectionRow label="Validity Period" value={`${(s.cert.not_before ?? "?").slice(0, 10)} → ${(s.cert.not_after ?? "?").slice(0, 10)}`} mono={false} />
        <SectionRow label="Pubkey SHA-256" value={s.cert.sha256} />
      </SectionBox>
    </div>
  );
}

// -------------------------------------------------------------------- attck ---
const TACTIC_ORDER = [
  "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
  "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
  "Exfiltration", "Impact",
];
export function MitreDetail({ mitre }: { mitre: MitreTechnique[] }) {
  if (!mitre.length)
    return <p className="text-[14px] text-muted">No ATT&CK techniques mapped from static signals. Dynamic behaviour may add more at detonation.</p>;
  const byTactic = new Map<string, MitreTechnique[]>();
  for (const t of mitre) {
    const k = t.tactic || "Uncatalogued";
    if (!byTactic.has(k)) byTactic.set(k, []);
    byTactic.get(k)!.push(t);
  }
  const tactics = [...byTactic.keys()].sort(
    (a, b) => (TACTIC_ORDER.indexOf(a) + 1 || 99) - (TACTIC_ORDER.indexOf(b) + 1 || 99),
  );
  return (
    <div className="flex flex-col gap-6">
      {tactics.map((tac) => (
        <div key={tac} className="overflow-hidden rounded-2xl border border-line bg-[color:var(--panel)] shadow-sm">
          <div className="border-b border-line px-5 py-4" style={{ backgroundColor: "color-mix(in srgb, var(--ink) 3%, var(--panel))" }}>
            <h3 className="font-display text-[15.5px] font-bold tracking-wide text-ink">{tac}</h3>
          </div>
          <div className="divide-y divide-[color:var(--line)]">
            {byTactic.get(tac)!.map((t) => (
              <div key={t.id} className="px-5 py-4 transition-colors hover:bg-[color:color-mix(in_srgb,var(--ink)_2%,transparent)]">
                <div className="flex items-center gap-2.5">
                  <span className="rounded bg-[color:var(--accent-tint)] px-1.5 py-0.5 font-mono text-[12px] font-bold text-[color:var(--accent-strong)]">{t.id}</span>
                  <span className="text-[14.5px] font-semibold text-ink">{t.name}</span>
                </div>
                <ul className="mt-2.5 space-y-1.5">
                  {t.evidence.map((e, i) => (
                    <li key={i} className="flex items-start gap-2 text-[12.5px] text-faint">
                      <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-faint" />
                      <span className="break-all font-mono leading-relaxed">{e}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}

function NotesDetail({ s, degradations }: { s: StaticResult; degradations: string[] }) {
  return (
    <div>
      {degradations.length > 0 && (
        <div className="mb-4 space-y-2">
          {degradations.map((d) => (
            <div key={d} className="flex items-start gap-2 rounded-xl border p-3.5 text-[13.5px]"
              style={{ borderColor: "color-mix(in srgb, var(--med) 30%, transparent)", background: "var(--med-tint)" }}>
              <TriangleAlert size={15} className="mt-0.5 shrink-0 text-med" />
              <span className="text-ink">{d}</span>
            </div>
          ))}
        </div>
      )}
      <ul className="space-y-2.5">
        {s.notes.map((n, i) => (
          <li key={i} className="flex items-start gap-3 rounded-xl border border-line bg-sunken px-4 py-3 text-[13.5px] leading-relaxed text-muted">
            <span className="mt-0.5 font-mono text-[11px] text-faint">{String(i + 1).padStart(2, "0")}</span>
            <span>{n}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// ================================================================= assembly ==
export function StaticReport({ data }: { data: CaseResult }) {
  const s = data.static!;
  return (
    <div className="space-y-5">
      <VerdictBanner data={data} />
      <KeyFacts s={s} />
      <FindingsPanel s={s} />

      <div className="pt-2">
        <div className="eyebrow mb-3">Full evidence · expand to explore</div>
        <div className="space-y-4">
          <DetailSection icon={<KeyRound size={19} />} title="Permissions" desc="Requested permissions, most-severe first"
            meta={<Chip>{s.permissions.length}</Chip>}>
            <PermissionsDetail s={s} />
          </DetailSection>
          <DetailSection icon={<Boxes size={19} />} title="Components, attack surface" desc="Activities, services, receivers & providers"
            meta={<Chip tone={s.components.some((c) => c.exported) ? "warn" : "neutral"}>{s.components.filter((c) => c.exported).length} exported</Chip>}>
            <ComponentsDetail s={s} />
          </DetailSection>
          <DetailSection icon={<Radar size={19} />} title="Indicators of compromise" desc="Recovered plaintext leads for triage"
            meta={<Chip>{s.static_extraction_yield} / {s.iocs.length}</Chip>}>
            <IndicatorsDetail s={s} />
          </DetailSection>
          <DetailSection icon={<Fingerprint size={19} />} title="Signing & integrity" desc="Hashes and the signing certificate"
            meta={s.cert.is_debug ? <Chip tone="warn">debug key</Chip> : <Chip>{s.cert.scheme}</Chip>}>
            <div className="flex flex-col gap-6">
              <ManifestDetail s={s} />
              <IntegrityDetail s={s} />
            </div>
          </DetailSection>
          <DetailSection icon={<Crosshair size={19} />} title="MITRE ATT&CK" desc="Capabilities evidenced by static signals"
            meta={<Chip>{data.score?.mitre.length ?? 0}</Chip>}>
            <MitreDetail mitre={data.score?.mitre ?? []} />
          </DetailSection>
          <DetailSection icon={<ScrollText size={19} />} title="Analyst notes & degradations" desc="Deterministic notes and any tool degradations">
            <NotesDetail s={s} degradations={data.score?.degradations ?? []} />
          </DetailSection>
        </div>
      </div>
    </div>
  );
}

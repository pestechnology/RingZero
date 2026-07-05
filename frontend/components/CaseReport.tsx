"use client";

// CaseReport, the plain-language, court-facing REPORT view, laid out as a SOBER, OFFICIAL
// cyber-forensic examination report (Indian FSL / §63 BSA format), NOT a product dashboard.
// One printed "sheet": a formal letterhead, numbered sections (1, 2, 3… / 3.1, 3.2…), thin rules
// between sections, factual language, monospace for hashes/IDs, and a formal two-part §63 certificate.
// Every user-facing word still comes from lib/plain.ts; anything technical hides behind a <Collapse>.
// The full pipeline lives under the Examiner toggle (app/page.tsx), untouched here.

import type { ReactNode } from "react";
import { Loader2 } from "lucide-react";
import type { CaseResult, CorrelationClass } from "@/lib/types";
import {
  verdict,
  findings,
  dataDestinations,
  coverageNote,
  sampleIdentity,
  ENDPOINT_CLASS,
} from "@/lib/plain";
import { Collapse, SeverityBadge, KeyVal } from "./primitives";
import { CorrelationView } from "./CorrelationView";

// ── plain-language translation of the pipeline stage token ────────────────────────────────────────────
function plainStage(stage: string): string {
  const s = (stage || "").toLowerCase();
  if (!s) return "getting things ready";
  if (s.includes("queue")) return "preparing the material";
  if (s.includes("static") || s.includes("inspect") || s.includes("code")) return "inspecting the application code";
  if (s.includes("detonat") || s.includes("sandbox") || s.includes("dynamic") || s.includes("run"))
    return "running it in a contained sandbox";
  if (s.includes("scor") || s.includes("correlat") || s.includes("weigh") || s.includes("triage"))
    return "weighing the evidence";
  if (s.includes("complete") || s.includes("done")) return "finalising the report";
  return "examining the material";
}

function reportDate(iso?: string | null): string {
  const d = iso ? new Date(iso) : new Date();
  const valid = isNaN(d.getTime()) ? new Date() : d;
  return valid.toLocaleDateString("en-IN", { day: "2-digit", month: "short", year: "numeric" });
}

// ── the formal letterhead ─────────────────────────────────────────────────────────────────────────────
function MetaRow({ k, v, mono = false }: { k: string; v: string; mono?: boolean }) {
  return (
    <tr>
      <td className="whitespace-nowrap py-0.5 pr-4 text-left align-baseline text-[10.5px] uppercase tracking-[0.08em] text-faint">
        {k}
      </td>
      <td className={`py-0.5 text-left align-baseline text-[12px] text-ink ${mono ? "break-all font-mono" : ""}`}>{v}</td>
    </tr>
  );
}

function Letterhead({ result }: { result: CaseResult | null }) {
  const caseId = result?.case_id || "-";
  const pdfUrl = result?.case_id
    ? `/api/cases/${encodeURIComponent(result.case_id)}/report.pdf`
    : null;
  return (
    <header className="border-b border-ink px-6 py-6 sm:px-8">
      <div className="flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
        <div className="min-w-0">
          <div className="eyebrow mb-1.5">Digital Evidence, Forensic Examination</div>
          <h1 className="font-display text-[19px] font-bold uppercase leading-tight tracking-[0.03em] text-ink sm:text-[22px]">
            Cyber-Forensic Examination Report
          </h1>
          <p className="mt-1.5 text-[12.5px] leading-relaxed text-muted">
            Snoop APK Threat Analysis · automated static &amp; controlled-dynamic examination
          </p>
        </div>
        <div className="flex flex-col items-start sm:items-end">
          <table className="border-collapse">
            <tbody>
              <MetaRow k="Report No." v={caseId} mono />
              <MetaRow k="Date" v={reportDate(result?.generated_at)} />
              <MetaRow k="Examining authority" v="Snoop APK Threat Analysis" />
            </tbody>
          </table>
          {pdfUrl && (
            <a
              href={pdfUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="mt-2.5 inline-block text-[12px] font-medium text-[color:var(--accent)] underline underline-offset-2 hover:opacity-80"
            >
              Download this report (PDF)
            </a>
          )}
        </div>
      </div>
    </header>
  );
}

// ── a numbered section of the report ──────────────────────────────────────────────────────────────────
function Section({
  n,
  title,
  subtitle,
  children,
}: {
  n: string;
  title: string;
  subtitle?: string;
  children: ReactNode;
}) {
  return (
    <section className="px-6 py-7 sm:px-8">
      <div className="mb-4 flex items-baseline gap-3">
        <span className="shrink-0 font-mono text-[13px] font-semibold text-[color:var(--accent)]">{n}</span>
        <div className="min-w-0">
          <h2 className="font-display text-[13.5px] font-bold uppercase tracking-[0.09em] text-ink">{title}</h2>
          {subtitle && <p className="mt-1 text-[13px] leading-relaxed text-muted">{subtitle}</p>}
        </div>
      </div>
      <div className="sm:pl-8">{children}</div>
    </section>
  );
}

// ── 1. Material received & identity ───────────────────────────────────────────────────────────────────
function IdentitySection({ result }: { result: CaseResult }) {
  const id = sampleIdentity(result.static);
  const md5 = result.static?.md5;
  const sha1 = result.static?.sha1;
  return (
    <Section n="1" title="Material Received & Identity">
      <dl>
        <KeyVal k="Item description" mono={false}>
          Android application package (.apk)
        </KeyVal>
        <KeyVal k="Application name" mono={false}>
          {id.name}
        </KeyVal>
        {id.pkg && <KeyVal k="Package">{id.pkg}</KeyVal>}
        {id.sha256 && (
          <KeyVal k="SHA-256">
            <span className="break-all">{id.sha256}</span>
          </KeyVal>
        )}
        {md5 && (
          <KeyVal k="MD5">
            <span className="break-all">{md5}</span>
          </KeyVal>
        )}
        {sha1 && (
          <KeyVal k="SHA-1">
            <span className="break-all">{sha1}</span>
          </KeyVal>
        )}
      </dl>
      <p className="mt-4 text-[13.5px] leading-relaxed text-muted">
        Condition: received as a digital file; examined on a working copy, the original&apos;s SHA-256 is
        recorded and unchanged.
      </p>
    </Section>
  );
}

// ── 2. Scope & methodology ────────────────────────────────────────────────────────────────────────────
function ScopeSection() {
  return (
    <Section n="2" title="Scope & Methodology">
      <p className="text-[14px] leading-relaxed text-body">
        The application was examined in two ways: (a) inspection of its code and declared permissions, and
        (b) controlled execution in an isolated, network-contained sandbox. The analysis was performed on a
        working copy so that the original is preserved.
      </p>
      <p className="mt-3 text-[13.5px] leading-relaxed text-muted">
        The examination was carried out by automated tooling; the findings below are recorded as
        investigative leads for review by a human examiner.
      </p>
    </Section>
  );
}

// ── 3. Findings (3.1, 3.2 …) ──────────────────────────────────────────────────────────────────────────
function FindingsSection({ result }: { result: CaseResult }) {
  const items = findings(result);
  return (
    <Section
      n="3"
      title="Findings"
      subtitle="Capabilities the application's own code requests, in plain language, most serious first."
    >
      {items.length ? (
        <ol className="space-y-5">
          {items.map((f, i) => (
            <li key={i}>
              <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1.5">
                <span className="shrink-0 font-mono text-[13px] font-semibold text-muted">3.{i + 1}</span>
                <span className="font-display text-[15px] font-semibold text-ink">{f.title}</span>
                <SeverityBadge level={f.severity} size="sm" />
              </div>
              <p className="mt-1.5 text-[14px] leading-relaxed text-body sm:pl-9">{f.plain}</p>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-muted sm:pl-9">
                <span className="font-semibold text-ink">Significance:</span> {f.why}
              </p>
              {f.detail && (
                <div className="sm:pl-9">
                  <Collapse label="Technical basis">
                    <span className="break-words font-mono text-[12.5px] text-muted">{f.detail}</span>
                  </Collapse>
                </div>
              )}
            </li>
          ))}
        </ol>
      ) : (
        <p className="text-[14px] leading-relaxed text-body">
          No high-risk capabilities stood out in the app&apos;s code. This is not a clearance, it only
          means nothing conclusive surfaced in this examination.
        </p>
      )}
    </Section>
  );
}

// ── 4. Network behaviour, declared vs. observed ──────────────────────────────────────────────────────
const CLASS_ORDER: CorrelationClass[] = ["DYNAMIC_ONLY", "BOTH", "STATIC_ONLY"];

function NetworkSection({ result }: { result: CaseResult }) {
  const dests = dataDestinations(result);
  const endpoints = result.score?.endpoints ?? [];
  return (
    <Section
      n="4"
      title="Network Behaviour, Declared vs. Observed"
      subtitle="The servers the application is linked to in its code, compared with the servers it actually contacted when executed."
    >
      {dests.length ? (
        <div className="space-y-4">
          {dests.map((d, i) => (
            <div key={i}>
              <p className="text-[14px] leading-relaxed text-body">{d.headline}</p>
              {d.traceable && (
                <p className="mt-2 border-l-2 border-[color:var(--accent)] pl-3 text-[13.5px] leading-relaxed text-body">
                  <span className="font-semibold text-[color:var(--accent)]">Investigative action:</span>{" "}
                  {d.traceable}
                </p>
              )}
            </div>
          ))}
        </div>
      ) : (
        <p className="text-[14px] leading-relaxed text-body">
          No outside server was recovered from the application while it ran. If the application was
          expected to misbehave, treat this as possible evasion, not a clean bill of health.
        </p>
      )}

      <p className="mt-4 text-[13.5px] leading-relaxed text-muted">
        <span className="font-semibold text-ink">Sandbox coverage:</span> {coverageNote(result)}
      </p>

      {endpoints.length > 0 && (
        <Collapse label="Full list of servers">
          <div className="space-y-4">
            {CLASS_ORDER.map((cls) => {
              const group = endpoints.filter((e) => e.correlation_class === cls);
              if (!group.length) return null;
              const meta = ENDPOINT_CLASS[cls];
              const emph = meta.tone === "crit";
              return (
                <div key={cls} className="border border-line">
                  <div className="border-b border-line bg-sunken px-3.5 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className="font-display text-[12px] font-bold uppercase tracking-[0.07em]"
                        style={{ color: emph ? "var(--crit)" : "var(--ink)" }}
                      >
                        {meta.label}
                      </span>
                      <span className="font-mono text-[11.5px] font-semibold text-faint">{group.length}</span>
                    </div>
                    <p className="mt-1 text-[11.5px] leading-snug text-muted">{meta.plain}</p>
                  </div>
                  <div className="divide-y divide-line">
                    {group.map((e, i) => (
                      <div key={e.key + i} className="px-3.5 py-2.5">
                        <div className="break-all font-mono text-[12px] text-ink">{e.key}</div>
                        {(e.host || e.ip) && (
                          <div className="mt-0.5 break-all font-mono text-[11px] text-faint">
                            {[e.host, e.ip].filter(Boolean).join(" · ")}
                          </div>
                        )}
                        {e.inconsistency && (
                          <div
                            className="mt-1 border-l-2 pl-2 text-[11.5px] leading-snug"
                            style={{ borderColor: "var(--crit)", color: "var(--crit)" }}
                          >
                            {e.inconsistency}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </Collapse>
      )}
    </Section>
  );
}

// ── 5. Assessment ─────────────────────────────────────────────────────────────────────────────────────
function AssessmentSection({ result }: { result: CaseResult }) {
  const v = verdict(result);
  return (
    <Section n="5" title="Assessment">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <span className="eyebrow">Investigative priority</span>
        <SeverityBadge level={v.priority} size="sm" />
      </div>
      <p className="text-[14.5px] leading-relaxed text-body">{v.headline}</p>
      <p className="mt-3 text-[13.5px] leading-relaxed text-muted">{v.calibration}</p>
    </Section>
  );
}

// ── 6. §63 BSA 2023 certificate, the formal two-part Schedule ─────────────────────────────────────────
function CertRow({ k, children, mono = false }: { k: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="flex flex-col gap-0.5 py-1.5 sm:flex-row sm:gap-4">
      <span className="w-48 shrink-0 text-[12.5px] text-muted">{k}</span>
      <span className={`min-w-0 break-words text-[12.5px] text-ink ${mono ? "break-all font-mono" : ""}`}>
        {children}
      </span>
    </div>
  );
}

function SigLine({ label }: { label: string }) {
  return (
    <div className="flex items-end gap-2 pt-3.5">
      <span className="shrink-0 text-[12.5px] text-muted">{label}</span>
      <span className="min-w-[110px] flex-1 border-b border-dotted border-line-strong pb-0.5">&nbsp;</span>
    </div>
  );
}

function CertificateSection({ result }: { result: CaseResult }) {
  const id = sampleIdentity(result.static);
  const md5 = result.static?.md5;
  const sha1 = result.static?.sha1;
  return (
    <Section n="6" title="Certificate under Section 63, Bharatiya Sakshya Adhiniyam 2023 (Schedule)">
      <div className="border border-line-strong">
        <div
          className="border-b border-line-strong px-4 py-2.5 text-[12.5px] font-semibold leading-snug"
          style={{ background: "var(--med-tint)", color: "color-mix(in srgb, var(--med) 82%, var(--ink))" }}
        >
          NOT VALID UNTIL SIGNED, this software cannot self-certify under §63(4).
        </div>

        {/* Part A, person in charge */}
        <div className="border-b border-line px-4 py-5">
          <h3 className="font-display text-[13px] font-bold uppercase tracking-[0.06em] text-ink">
            Part A, Certificate by the person in charge of the device / electronic record
          </h3>
          <div className="mt-3">
            <CertRow k="Description of record">Android application package (.apk)</CertRow>
            <CertRow k="Application">{id.name}</CertRow>
            {id.pkg && <CertRow k="Package">{id.pkg}</CertRow>}
            {id.sha256 && (
              <CertRow k="SHA-256" mono>
                {id.sha256}
              </CertRow>
            )}
            {md5 && (
              <CertRow k="MD5" mono>
                {md5}
              </CertRow>
            )}
            {sha1 && (
              <CertRow k="SHA-1" mono>
                {sha1}
              </CertRow>
            )}
          </div>
          <div className="mt-4 grid gap-x-8 border-t border-dotted border-line pt-1 sm:grid-cols-2">
            <SigLine label="Name:" />
            <SigLine label="Designation:" />
            <SigLine label="Date:" />
            <SigLine label="Signature:" />
          </div>
        </div>

        {/* Part B, the expert */}
        <div className="px-4 py-5">
          <h3 className="font-display text-[13px] font-bold uppercase tracking-[0.06em] text-ink">
            Part B, Certificate by the Expert
          </h3>
          <div className="mt-3">
            <CertRow k="Examination method">
              Automated static inspection of code &amp; declared permissions, and controlled execution in an
              isolated, network-contained sandbox.
            </CertRow>
            <CertRow k="Examining tool">Snoop APK Threat Analysis</CertRow>
            {id.sha256 && (
              <CertRow k="SHA-256 (working copy)" mono>
                {id.sha256}
              </CertRow>
            )}
            {md5 && (
              <CertRow k="MD5" mono>
                {md5}
              </CertRow>
            )}
            {sha1 && (
              <CertRow k="SHA-1" mono>
                {sha1}
              </CertRow>
            )}
          </div>
          <div className="mt-4 grid gap-x-8 border-t border-dotted border-line pt-1 sm:grid-cols-2">
            <SigLine label="Expert name:" />
            <SigLine label="Qualification:" />
            <SigLine label="Date:" />
            <SigLine label="Signature:" />
          </div>
        </div>
      </div>
      <p className="mt-3 text-[12px] leading-relaxed text-faint">
        Section 63, Bharatiya Sakshya Adhiniyam 2023, governs the admissibility of electronic records (in
        force from 1 July 2024; it replaces the earlier, now-repealed provision of the Indian Evidence Act).
        This certificate is generated pre-filled and unsigned; the tool cannot self-certify under §63(4).
      </p>
    </Section>
  );
}

// ── 7. Tool processing log (intra-tool custody) ───────────────────────────────────────────────────────
function ProcessingLogSection({ result }: { result: CaseResult }) {
  const id = sampleIdentity(result.static);
  const steps: { k: string; v: string }[] = [
    { k: "Acquired", v: "A working copy was created from the submitted file, and its SHA-256 was recorded." },
    {
      k: "Analysed",
      v: "The working copy underwent automated static inspection and controlled execution in the sandbox.",
    },
    {
      k: "Report generated",
      v: `The findings were compiled into this report${result.generated_at ? ` on ${reportDate(result.generated_at)}` : ""}.`,
    },
  ];
  return (
    <Section n="7" title="Tool Processing Log (Intra-Tool Custody)">
      <ol className="space-y-2.5">
        {steps.map((s, i) => (
          <li key={i} className="flex gap-3 text-[13.5px] leading-relaxed">
            <span className="shrink-0 font-mono text-[12px] font-semibold text-[color:var(--accent)]">
              {i + 1}.
            </span>
            <span className="text-body">
              <span className="font-semibold text-ink">{s.k}.</span> {s.v}
            </span>
          </li>
        ))}
      </ol>
      {id.sha256 && (
        <p className="mt-3 break-all font-mono text-[12px] text-muted">Sample SHA-256: {id.sha256}</p>
      )}
      <p className="mt-3 text-[12.5px] leading-relaxed text-muted">
        This is the tool&apos;s internal processing log, not a legal chain of custody; the signed Section 63
        certificate and the seizure records establish custody.
      </p>
    </Section>
  );
}

// ── 8. Limitations & declaration ──────────────────────────────────────────────────────────────────────
function LimitationsSection({ result }: { result: CaseResult }) {
  const v = verdict(result);
  const benchmark = result.score?.benchmark_note;
  return (
    <Section n="8" title="Limitations & Declaration">
      <ul className="space-y-2 text-[13.5px] leading-relaxed text-body">
        <li className="flex gap-2">
          <span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-faint" />
          <span>{v.calibration}</span>
        </li>
        <li className="flex gap-2">
          <span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-faint" />
          <span>
            An application that stayed quiet during controlled execution may be evading analysis; a quiet or
            dormant result is inconclusive and is not a clean bill of health.
          </span>
        </li>
        {benchmark && (
          <li className="flex gap-2">
            <span className="mt-2 h-1 w-1 shrink-0 rounded-full bg-faint" />
            <span>{benchmark}</span>
          </li>
        )}
      </ul>
      <div className="mt-5 border-t border-dotted border-line pt-4">
        <p className="text-[13px] leading-relaxed text-muted">
          I, the undersigned examiner, declare that the examination was carried out as recorded above and
          that the contents of this report are true to the best of my knowledge and belief.
        </p>
        <div className="mt-2 grid gap-x-8 sm:grid-cols-2">
          <SigLine label="Examiner:" />
          <SigLine label="Date:" />
        </div>
      </div>
    </Section>
  );
}

// ── 9. Annexure, technical detail ────────────────────────────────────────────────────────────────────
function AnnexureSection({ result }: { result: CaseResult }) {
  return (
    <Section n="9" title="Annexure, Technical Detail">
      <p className="text-[13.5px] leading-relaxed text-muted">
        The complete static, dynamic and correlation breakdown is available in the{" "}
        <span className="font-semibold text-ink">Examiner view</span> (top-right). A summary of the
        correlation is embedded below.
      </p>
      <Collapse label="Show technical annexure">
        <div className="-mx-3.5">
          <CorrelationView result={result} />
        </div>
      </Collapse>
    </Section>
  );
}

// ── running state, a sober one-liner, not a flashy animation ─────────────────────────────────────────
function RunningState({ result, stage }: { result: CaseResult | null; stage: string }) {
  return (
    <div className="mx-auto max-w-4xl pb-16">
      <article className="overflow-hidden rounded-[3px] border border-line bg-panel shadow-sm">
        <Letterhead result={result} />
        <div className="px-6 py-10 sm:px-8">
          <div className="flex items-center gap-2.5 text-[14px] font-medium text-ink">
            <Loader2 size={15} className="spin text-[color:var(--accent)]" />
            Examination in progress, {plainStage(stage)}…
          </div>
          <p className="mt-2 max-w-xl text-[13px] leading-relaxed text-muted">
            The application is being examined in a sealed, offline environment so it cannot reach a real
            device or the wider internet. This report will populate once the examination completes.
          </p>
        </div>
      </article>
    </div>
  );
}

// ── the one printed sheet ─────────────────────────────────────────────────────────────────────────────
export function CaseReport({
  result,
  running,
  stage,
}: {
  result: CaseResult | null;
  running: boolean;
  stage: string;
}) {
  if (running) return <RunningState result={result} stage={stage} />;
  if (!result) return null;

  return (
    <div className="mx-auto max-w-4xl pb-16">
      <article className="overflow-hidden rounded-[3px] border border-line bg-panel shadow-sm">
        <Letterhead result={result} />
        <div className="divide-y divide-line">
          <IdentitySection result={result} />
          <ScopeSection />
          <FindingsSection result={result} />
          <NetworkSection result={result} />
          <AssessmentSection result={result} />
          <CertificateSection result={result} />
          <ProcessingLogSection result={result} />
          <LimitationsSection result={result} />
          <AnnexureSection result={result} />
        </div>
      </article>
    </div>
  );
}

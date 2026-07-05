// Mirrors backend/scripts/benchmark.py :: static_suspicious() — the TRANSPARENT static pre-screen.
// This is investigative TRIAGE ("flag this sample for DYNAMIC detonation"), NOT a C2 verdict and
// NEVER "clean": a non-flag means static analysis alone is INCONCLUSIVE — detonate to decide.

import type { StaticResult } from "./types";

export const PACKER_FLAG = 50;
export const C2_IOC_TYPES = new Set(["telegram_token", "discord_webhook", "firebase"]);

export interface PrescreenResult {
  flagged: boolean; // dangerous_combos OR c2_service_ioc
  reasons: string[]; // human-readable reasons the flag fired
  // the individual static signals, characterised separately (some NOT OR-ed into the flag)
  signals: {
    key: string;
    label: string;
    fired: boolean;
    inFlag: boolean; // does this signal contribute to the detonation flag?
    note: string;
  }[];
}

export function prescreen(s: StaticResult): PrescreenResult {
  const hasCombos = s.dangerous_combos.length > 0;
  const hasC2Ioc = s.iocs.some((i) => C2_IOC_TYPES.has(i.type));
  const hasPublicIp = s.iocs.some(
    (i) => i.type === "ipv4" && i.provenance.includes("scope=public"),
  );

  const reasons: string[] = [];
  if (hasCombos) reasons.push(`dangerous_combos ×${s.dangerous_combos.length}`);
  if (hasC2Ioc) reasons.push("named C2 channel token (c2_service_ioc)");

  return {
    flagged: hasCombos || hasC2Ioc,
    reasons,
    signals: [
      {
        key: "dangerous_combos",
        label: "Dangerous permission combos",
        fired: hasCombos,
        inFlag: true,
        note: "The one real discriminator: fires on 90.3% [86.5–93.2] of C2-family malware vs 9.7% [6.8–13.5] benign.",
      },
      {
        key: "c2_service_ioc",
        label: "Named C2 channel token",
        fired: hasC2Ioc,
        inFlag: true,
        note: "Rare, high-signal escape hatch — a Telegram/Discord/Firebase channel left in plaintext.",
      },
      {
        key: "packer",
        label: `Packer / obfuscation ≥ ${PACKER_FLAG}`,
        fired: s.packer_score >= PACKER_FLAG,
        inFlag: false,
        note: "NOT flagged: inverted on this set — benign 22.0% > malware 8.3% (benign RASP/DRM/ad-SDK packers).",
      },
      {
        key: "hardcoded_public_ip",
        label: "Hard-coded public IP",
        fired: hasPublicIp,
        inFlag: false,
        note: "NOT flagged: noisy — benign 28.0% (CDN/analytics endpoints). Not specific.",
      },
      {
        key: "must_run_dynamically",
        label: "Must run dynamically",
        fired: s.must_run_dynamically,
        inFlag: false,
        note: "NOT flagged: not discriminative — routes to dynamic regardless, but doesn't imply malice.",
      },
      {
        key: "native_libs",
        label: "Native libraries present",
        fired: s.native_abis.length > 0,
        inFlag: false,
        note: "NOT flagged: not discriminative on its own.",
      },
    ],
  };
}

// Honest benchmark line — always with N + a confidence interval, never a bare %.
export const BENCHMARK_NOTE =
  "Pre-screen rule = dangerous_combos OR c2_service_ioc. Benchmarked on an internal, non-representative " +
  "eval set (N=300 MalwareBazaar C2-family malware + 300 AndroZoo vt=0 benign, WEAK labels, Wilson 95% CIs). " +
  "Recall ~90%; composite benign false-positive rate lies in [9.7%, 14.0%]. This is a benchmark on a triage " +
  "heuristic — not a validated tool error rate. A non-flag is never “clean”: static alone is inconclusive.";

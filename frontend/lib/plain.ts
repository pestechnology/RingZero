// plain.ts, turn the technical CaseResult into PLAIN LANGUAGE for a non-technical officer / magistrate.
//
// This is the single place the report gets its words. Rules (from the mission + honesty guardrails):
//   * No jargon in anything returned here. "C2" -> "the attacker's server"; "IOC" -> "clue"; packer,
//     Frida, SSL_write, DYNAMIC_ONLY never leave this file (they live under "Technical details").
//   * NEVER "verdict" / "guilty" / "clean". The top line is an Investigative-priority LEAD.
//   * A run that revealed little is "could not be determined, possibly hiding", NOT "safe/clean".
//   * The tool SUPPORTS the investigation; it does not by itself make anything court-admissible.

import type {
  CaseResult,
  CorrelationClass,
  InvestigativePriority,
  Permission,
  StaticResult,
} from "./types";

// ── the headline the officer reads first ────────────────────────────────────────────────────────────
export interface Verdict {
  priority: InvestigativePriority;
  band: "crit" | "high" | "med" | "low" | "inconc"; // colour token (globals.css)
  headline: string; // one plain sentence, what this means, no jargon
  calibration: string; // the honest "this is a lead, not a court verdict" line
}

const BAND: Record<InvestigativePriority, Verdict["band"]> = {
  CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low", INCONCLUSIVE: "inconc",
};

export function verdict(r: CaseResult): Verdict {
  const p = r.priority;
  const headline =
    p === "CRITICAL" || p === "HIGH"
      ? "This app behaves like harmful software, it shows strong signs of secretly collecting the phone's data and sending it to an outside party."
      : p === "MEDIUM"
        ? "This app shows some concerning behaviour that is worth a closer look."
        : p === "LOW"
          ? "No strong signs of harmful behaviour were seen. This is not a clearance, it only means nothing conclusive surfaced in this test."
          : "The result could not be determined, the app did not reveal enough when it was run. This is NOT a clean bill of health: a harmful app can stay quiet on purpose to avoid being caught.";
  return {
    priority: p,
    band: BAND[p],
    headline,
    calibration:
      "This is an investigative lead to guide the inquiry, not a court verdict, and not a statement of guilt. The tool supports the investigation; it does not by itself make anything court-admissible.",
  };
}

// ── plain-language finding cards ────────────────────────────────────────────────────────────────────
export interface Finding {
  icon: string; // emoji, kept simple + universally readable
  title: string; // plain, no jargon
  plain: string; // one sentence a non-technical reader understands
  why: string; // why it matters to an investigator
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  detail?: string; // the technical fact (permission name, etc.), shown only under "Technical details"
}

// What a dangerous Android permission ACTUALLY means to a victim, in plain words.
const PERMISSION_PLAIN: Record<string, Omit<Finding, "detail" | "severity">> = {
  READ_SMS: { icon: "📩", title: "Can read your text messages", plain: "It can silently read incoming texts, including the one-time passcodes (OTPs) banks send.", why: "Stealing OTPs is the usual way attackers drain a victim's bank account." },
  RECEIVE_SMS: { icon: "📩", title: "Can intercept incoming texts", plain: "It sees every text the moment it arrives, before you do.", why: "Lets it grab bank OTPs and hide the evidence." },
  SEND_SMS: { icon: "📤", title: "Can send texts on its own", plain: "It can send text messages from the phone without the owner knowing.", why: "Used for premium-rate fraud and to spread itself to the victim's contacts." },
  READ_CONTACTS: { icon: "👥", title: "Can copy your contacts", plain: "It can read and copy the phone's entire address book.", why: "The contact list is sold or used to target the victim's family and friends." },
  READ_CALL_LOG: { icon: "📞", title: "Can read your call history", plain: "It can see who the phone has called and been called by.", why: "Reveals the victim's contacts and relationships." },
  SYSTEM_ALERT_WINDOW: { icon: "🪟", title: "Can draw fake screens over other apps", plain: "It can put a fake screen on top of a real app, for example, a fake bank login over the real bank app.", why: "This is the classic trick to steal passwords and card details ('overlay phishing')." },
  REQUEST_INSTALL_PACKAGES: { icon: "📦", title: "Can install more apps", plain: "It can install additional apps onto the phone.", why: "Droppers use this to install a hidden second app that does the real damage." },
  BIND_ACCESSIBILITY_SERVICE: { icon: "🎛️", title: "Can control the phone for you", plain: "It can read what's on screen and tap and type on the owner's behalf.", why: "This is near-total remote control of the phone." },
  BIND_DEVICE_ADMIN: { icon: "🔒", title: "Can lock or wipe the phone", plain: "It can take administrator control, lock the screen or erase the phone.", why: "Used for extortion and to destroy evidence." },
  READ_PHONE_STATE: { icon: "🆔", title: "Can read the phone's identity", plain: "It can read the phone number and device IDs (like the IMEI).", why: "Used to uniquely fingerprint and track the victim's device." },
  RECEIVE_BOOT_COMPLETED: { icon: "🔁", title: "Runs itself every time the phone starts", plain: "It launches automatically in the background whenever the phone is switched on.", why: "This is how it stays on the phone and keeps working even after a restart." },
  RECORD_AUDIO: { icon: "🎙️", title: "Can record audio", plain: "It can turn on the microphone and record.", why: "Covert surveillance of the victim." },
  CAMERA: { icon: "📷", title: "Can use the camera", plain: "It can take photos or video.", why: "Covert surveillance of the victim." },
  ACCESS_FINE_LOCATION: { icon: "📍", title: "Can track your location", plain: "It can read the phone's precise GPS location.", why: "Physically tracks the victim." },
};

const PERM_SEVERITY: Record<string, Finding["severity"]> = {
  BIND_ACCESSIBILITY_SERVICE: "CRITICAL", SYSTEM_ALERT_WINDOW: "CRITICAL", READ_SMS: "CRITICAL",
  RECEIVE_SMS: "CRITICAL", SEND_SMS: "HIGH", REQUEST_INSTALL_PACKAGES: "HIGH", BIND_DEVICE_ADMIN: "HIGH",
  READ_CONTACTS: "HIGH", RECORD_AUDIO: "HIGH", CAMERA: "MEDIUM", READ_CALL_LOG: "MEDIUM",
  RECEIVE_BOOT_COMPLETED: "MEDIUM", READ_PHONE_STATE: "LOW", ACCESS_FINE_LOCATION: "MEDIUM",
};

function permShort(name: string): string {
  return name.split(".").pop() || name; // android.permission.READ_SMS -> READ_SMS
}

/** Plain-language findings, most serious first, de-duplicated, derived from permissions + packer + payloads. */
export function findings(r: CaseResult): Finding[] {
  const s = r.static;
  const out: Finding[] = [];
  const seen = new Set<string>();

  if (s) {
    for (const perm of s.permissions) {
      const key = permShort(perm.name);
      const meta = PERMISSION_PLAIN[key];
      if (!meta || seen.has(key)) continue;
      seen.add(key);
      out.push({ ...meta, severity: PERM_SEVERITY[key] || "MEDIUM", detail: perm.name });
    }
    // hides its real code (packer)
    if ((s.packer_names && s.packer_names.length) || s.packer_score >= 50) {
      out.push({
        icon: "🎭", title: "Hides what it really does", severity: "HIGH",
        plain: "The app is deliberately scrambled so its true behaviour is hidden from inspection.",
        why: "Ordinary apps don't do this, deliberate hiding is a strong sign of harmful intent.",
        detail: `packer: ${(s.packer_names || []).join(", ") || `score ${s.packer_score}/100`}`,
      });
    }
    // carries a hidden second app (dropper)
    if (s.encrypted_payloads && s.encrypted_payloads.length) {
      out.push({
        icon: "🧅", title: "Carries a hidden second app inside it", severity: "HIGH",
        plain: "It contains an encrypted, hidden payload that only unpacks and runs once the app is opened.",
        why: "This 'dropper' pattern is used to smuggle the real harmful app past app-store and antivirus checks.",
        detail: `${s.encrypted_payloads.length} encrypted payload(s) bundled`,
      });
    }
  }

  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 } as const;
  return out.sort((a, b) => rank[a.severity] - rank[b.severity]);
}

// ── "where does it send the data", the recovered backend, in plain words ─────────────────────────────
export interface DataDestination {
  headline: string; // plain: what/where
  traceable: string | null; // the actionable "you can trace this via…" line
  recovered: string | null; // the raw recovered endpoint (shown under Technical)
}

export function dataDestinations(r: CaseResult): DataDestination[] {
  const cands = r.score?.candidates ?? [];
  return cands.map((c) => {
    const isFirebase = (c.service || "").toLowerCase() === "firebase";
    const project = c.recovered_endpoint?.replace(/^firebase project:\s*/i, "") ?? null;
    if (isFirebase && project) {
      return {
        headline: `Its real backend is a Google Firebase project named "${project}", a private server that has no connection to the app it pretends to be.`,
        traceable: "This is traceable: a court order to Google can identify who created and controls this project.",
        recovered: c.recovered_endpoint ?? null,
      };
    }
    return {
      headline: `It sends data to an outside server the app never openly declares${c.recovered_endpoint ? `: ${c.recovered_endpoint}` : "."}`,
      traceable: null,
      recovered: c.recovered_endpoint ?? null,
    };
  });
}

// ── the static↔dynamic matrix, relabelled for a non-technical reader ──────────────────────────────────
export const ENDPOINT_CLASS: Record<CorrelationClass, { label: string; plain: string; tone: "crit" | "med" | "low" }> = {
  DYNAMIC_ONLY: {
    label: "Hidden server", tone: "crit",
    plain: "The app contacts this server ONLY when it runs, it is nowhere in the app's declared code. Hiding a server this way is the most suspicious pattern.",
  },
  BOTH: {
    label: "Declared and used", tone: "med",
    plain: "This server appears both in the app's code and in what it actually contacted when run.",
  },
  STATIC_ONLY: {
    label: "Listed but never used", tone: "low",
    plain: "This address is written in the app but was never contacted when run, often a decoy, or only used under certain conditions.",
  },
};

// ── the honest "what we could / couldn't see" line ────────────────────────────────────────────────────
export function coverageNote(r: CaseResult): string {
  if (!r.behavior_present) {
    return "The app was not run in the sandbox for this result, so this is based on inspection of its code alone.";
  }
  const adequate = r.score?.coverage?.adequate;
  return adequate
    ? "The app was run in a safe, isolated sandbox and it revealed the behaviour above."
    : "The app was run in a safe, isolated sandbox but stayed largely quiet. Absence of behaviour is NOT proof it is safe, it can be a deliberate attempt to avoid detection.";
}

// human-readable file identity for the custody line
export function sampleIdentity(s: StaticResult | null | undefined) {
  return {
    name: s?.app_label || s?.package || "Unknown app",
    pkg: s?.package || "",
    sha256: s?.sha256 || "",
  };
}

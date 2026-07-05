# CLAUDE.md — Project Guardrails

> Guidance for Claude Code (and any AI agent) in this repo. Companion: `AGENTS.md`. Full spec: `.claude/plans/apk-threat-analysis-platform.md` (v3, twice-reviewed) — read it before implementing. Plain-English overview: `README.md`.

## 🔒 Root guardrail (read first)
**The project root `/Users/mohitpaddhariya/flagship-projects/c2-cidecode` is the ONLY working root.** Write everything inside it — code, docs, plans. Never write to `~`, `~/.claude`, or `/tmp`. Plans → `.claude/plans/`. Evidence → `backend/evidence/` (gitignored, encrypted). Samples → `backend/tests/samples/` (gitignored, password-zipped). Read-only reference outside the root: `~/APK_Threat_Analysis_Platform_C2_Detection_Supporting_Document.md`.

## Project
**APK Threat Analysis Platform with C2 Detection** — web platform doing automated **static + controlled dynamic** analysis of Android APKs to surface C2 infrastructure, malicious behaviour, and forensic artefacts **as investigative leads for a human examiner**, for CIDECODE 2026 (Karnataka CID / CCITR / PES). Optimise for **operational usefulness + calibrated honesty**, not novelty.

## Honest-positioning rules (enforce in CI lints, not just prose)
- Output is **investigative triage**. Top label = **"Investigative priority: CRITICAL"**, never "verdict"/"guilty".
- The tool **supports** forensic process; it does **not** confer court admissibility.
- Calibration = **"benchmark on an internal, non-representative eval set (N=X), not a validated tool error rate"** + always a confidence interval. Never a bare percentage.
- Dormant/evasive/undetonated samples = **"inconclusive — possible evasion," never "clean."**
- "Reproducible **conclusion** (stable triage band + recovered-IOC set)", not byte-identical; "reproducible **environment**", not reproducible live-malware results.
- **CI lint must fail the build** if `§65B`/`65B` appears on any generated artefact/UI/filename (BSA 2023 §63 is operative; IEA §65B is repealed — historical footnote only).

## Locked technical decisions (don't relitigate)
- **Python 3.11** (NOT 3.14). **androguard** (NOT MobSF). **scapy + tshark subprocess** for PCAP.
- **FastAPI + SQLModel under SQLCipher + Redis/arq**; **supervisor process owns the emulator** (a worker kill must not orphan it). **Next.js 14 + shadcn/ui**; OpenAPI → generated TS types. **WeasyPrint** PDF.
- **Dynamic engine (AVD + Frida) is the CORE** and the single biggest risk → **de-risk it FIRST** (P0 hard-time-boxed spike, day-5 go/no-go, pre-staged Linux/KVM pivot, **P4a minimum detonation by week 2**). **PCAP upload is an INGEST fallback only — it cannot produce the live-decryption differentiator.**
- **The differentiator is single-shot runtime recovery:** a **native `SSL_write`/`SSL_read` hook** reads plaintext before encryption (defeats cert pinning + TLS 1.3 + ECH, gives authoritative pid/fd/dst/plaintext binding) — this, not the static-vs-dynamic delta and not beaconing periodicity. `static_extraction_yield` prevents an empty static side from inflating scores.
- Scoring is **conjunctive** with **per-signal caps** AND an **"evidence-degraded" single-class HIGH** path so evasive samples aren't zeroed. Pattern-gated (not brand-gated) + category-aware base-rate prior + a brand-independent **behaviour-level PII-exfil backstop**.
- **Demo-tier vs hardened-tier:** ship the security/forensic **data model + design** now, demonstrate a demo-tier runtime, defer hardened runtime (runtime RBAC, per-case DEK/KEK + crypto-shred, PAdES/RFC3161, the other 8 dashboard tabs) to the roadmap. State this plainly.

## Forensic/legal framing
BSA 2023 §63 worksheet is the **two-part** Schedule cert (**Part A** person-in-charge + **Part B** expert/examiner), **pre-filled and UNSIGNED** ("NOT VALID UNTIL SIGNED — software cannot self-certify under §63(4)"). The in-tool trail is the **"Tool Processing Log / intra-tool custody"**; the hash check renders **"asserted-vs-ingest integrity: consistent"**, never "chain-of-custody: verified". The PDF signature is **tamper-evidence only** (demo uses a self-signed cert, labelled).

## Safety (non-negotiable — we run real malware)
- **Real malware NEVER on the macOS dev/presenter box.** Only a disposable, fully-revertible, network-**segmented Linux VM**, reverted after every run.
- Fail-closed pre-detonation egress assertion (incl. IPv6); detonation box **cannot reach the evidence store**; sinkhole "continue" responses rate-limited/logged/never-relayed.
- Samples password-zipped + gitignored + SHA-256 logged. Demo app uses **seeded fake PII only**.

## Conventions
- Follow phases P0→P7. CI from P1: scorer golden-fixtures, behavior.v1 schema validation, IOC-regex units, contract test, dynamic detonation smoke, §65B lint, SBOM fail-on-critical.
- Pipeline stages share one typed downstream path so dynamic-run and uploaded-PCAP inputs converge.
- Dynamic engine must **always** emit a schema-valid `behavior.json` + closeable `raw.pcap`, recording `degradations[]` distinguishing tool-FAILURE from malware-DORMANCY.
- **Docs practice:** all human-facing docs live in `docs/` (e.g. `docs/static-flow.md`); keep the repo **root** clean — only `README.md`, `CLAUDE.md`, `AGENTS.md` stay at root (tooling + GitHub convention require them there); everything else goes in `docs/`. Plans stay in `.claude/plans/`.
- Update this file + the plan when a locked decision genuinely changes.

# AGENTS.md — Guardrails for AI Agents

> For any AI coding agent (Codex, Cursor, Gemini, etc.). Claude-specific companion: `CLAUDE.md`. Full spec: `.claude/plans/apk-threat-analysis-platform.md` (v3). Plain-English overview: `README.md`.

## 🔒 Root guardrail (read first)
**The project root `/Users/mohitpaddhariya/flagship-projects/c2-cidecode` is the ONLY working root.** Create/write/edit everything inside it; never `~`, `~/.claude`, or `/tmp`. Plans → `.claude/plans/`. Evidence → `backend/evidence/` (gitignored, encrypted). Samples → `backend/tests/samples/` (gitignored, password-zipped).

## What this is
**APK Threat Analysis Platform with C2 Detection** for the CIDECODE 2026 police/forensics hackathon (Karnataka CID / CCITR / PES). Web app: automated **static + controlled dynamic** analysis of Android APKs → C2 infrastructure, malicious behaviour, forensic artefacts, **as leads for a human examiner**. Output = investigator dashboard + examiner's evidence package.

## Honest positioning (enforce in CI, not just prose)
- Investigative triage, not a verdict. Top label **"Investigative priority: CRITICAL"**, never "guilty".
- Supports forensic process; does NOT confer admissibility.
- Calibration = **internal-eval-set benchmark (N=X) with a confidence interval**, NOT a tool error rate.
- Dormant/evasive sample = **"inconclusive — possible evasion," never "clean."**
- "Reproducible conclusion", not byte-identical results.
- **CI lint fails the build** if `§65B`/`65B` appears on any generated artefact/UI/filename (BSA 2023 §63 operative; IEA §65B repealed → footnote only).

## Locked decisions
- Python **3.11** (not 3.14); static = **androguard** (not MobSF); PCAP = **scapy + tshark**.
- FastAPI + SQLModel/SQLCipher + Redis/arq with a **supervisor-owned emulator**; Next.js 14 + shadcn/ui; OpenAPI→TS; WeasyPrint PDF.
- **Dynamic engine (AVD + Frida) = CORE and #1 risk → de-risk first**: P0 hard-time-boxed spike (day-5 go/no-go), pre-staged Linux/KVM pivot, **P4a minimum detonation by week 2**. **PCAP upload = ingest fallback only** (cannot produce live decryption).
- Differentiator = **single-shot native `SSL_write`/`SSL_read` plaintext recovery** (beats pinning + TLS 1.3 + ECH; authoritative pid/fd/dst binding) — not the static-vs-dynamic delta, not beaconing periodicity.
- Scoring = **conjunctive + per-signal caps + an "evidence-degraded" single-class HIGH** path; pattern-gated; category-aware base-rate prior; brand-independent behaviour-level PII-exfil backstop.
- **Demo-tier vs hardened-tier:** ship the security data model + design now, demo a demo-tier runtime, defer hardened runtime (runtime RBAC, per-case DEK/KEK + crypto-shred, PAdES/RFC3161, 8 extra tabs) to roadmap.

## Forensic/legal
BSA §63 worksheet is the **two-part** Schedule cert (**Part A** person-in-charge + **Part B** expert), **pre-filled, UNSIGNED** with a not-valid-until-signed banner. In-tool trail = "Tool Processing Log / intra-tool custody"; hash check = "asserted-vs-ingest integrity: consistent" (not "verified"). PDF signature = tamper-evidence only (self-signed demo cert, labelled).

## Safety (we run real malware)
- **Real malware NEVER on the macOS dev/presenter box** — only a disposable, fully-revertible, segmented Linux VM, reverted after every run. Fail-closed egress assertion (incl. IPv6); detonation box can't reach the evidence store; sinkhole "continue" channel rate-limited/logged/never-relayed.
- Samples password-zipped, gitignored, SHA-256 logged. Demo app uses seeded fake PII only.

## Conventions
- Phases P0→P7. CI from P1: scorer golden-fixtures, behavior.v1 schema validation, IOC-regex units, contract test, dynamic detonation smoke, §65B lint, SBOM fail-on-critical.
- Pipeline stages share one typed downstream path (dynamic-run and uploaded-PCAP converge).
- Dynamic engine always emits a valid `behavior.json` + closeable `raw.pcap`, recording `degradations[]` distinguishing tool-FAILURE from malware-DORMANCY.
- **Docs practice:** human-facing docs live in `docs/` (e.g. `docs/static-flow.md`); keep the repo **root** clean — only `README.md`, `CLAUDE.md`, `AGENTS.md` stay at root (tooling/convention). Plans stay in `.claude/plans/`.

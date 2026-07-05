# Overnight build report

> Branch `overnight-build`. Calibrated honesty applies to this report too: what's green is green, what's code-only says so, what's deferred says why.

## TL;DR
A **working, test-green, fully-traceable deterministic pipeline** got built end-to-end: upload an APK → static analysis → conjunctive C2 scoring → MITRE → a real forensic **PDF** (two-part BSA §63, §65B-free), served over a **FastAPI** API, with a **Next.js dashboard**. The entire **dynamic engine + Frida hooks + AI gateway are written but never executed** (as instructed). **163 tests pass, ruff clean.** The adversarial-review pass **caught and I fixed two serious bugs** that the modules' own tests missed.

## What you can run right now
```bash
# backend
cd backend && .venv/bin/uvicorn app.main:app --reload
# in another shell:
curl -X POST localhost:8000/api/demo/seed            # -> a CRITICAL demo case (hero fixture, no APK needed)
curl localhost:8000/api/cases                         # list
curl localhost:8000/api/cases/CID-2026-0001 | jq .    # full scored CaseResult (+ MITRE)
curl localhost:8000/api/cases/CID-2026-0001/report.pdf -o report.pdf   # real forensic PDF
# frontend (offline dashboard renders the hero case)
cd frontend && npm run dev    # http://localhost:3000
# tests
cd backend && .venv/bin/pytest --timeout=25 -p no:warnings   # 163 passed
```

## Status table

| Area | State | Notes |
|---|---|---|
| Foundation + **traceability** (trace_id, per-case `trace.jsonl`) | ✅ | every stage instrumented |
| Frozen `behavior.v1` contract + golden fixtures | ✅ | hero/benign/dormant/evasive |
| **Scorer** (conjunctive, coverage-gated, deterministic) | ✅ | golden: hero→CRITICAL, benign→LOW, dormant→INCONCLUSIVE, evasive→degraded-HIGH; **no AI in the decider** |
| IOC extractor (regex + base64-recurse) | ✅ | ReDoS fixed (see below) |
| Static engine (androguard) | ✅ **APK-tested** | validated on a real benign F-Droid APK: metadata/cert/perms/components/ABI all correct, scorer → INCONCLUSIVE (0 C2 candidates); the run caught+fixed 3 IOC false-positive classes (yield 226→62) |
| PCAP engine (scapy: DNS/SNI/HTTP/flows/beacon) | ✅ | tested on synthetic pcap |
| MITRE mapper | ✅ + **wired** | verifier caught it was never assigned — orchestrator now wires it |
| Enrichment (VT/abuse.ch/MaxMind) | ✅ code | abstains offline; live needs your `.env` keys (present) |
| Report builder (WeasyPrint PDF + two-part §63) | ✅ | real `%PDF`, §65B-free, Part A + Part B |
| Orchestrator + end-to-end | ✅ | static→score→MITRE→plain-English→CaseResult |
| Honesty lints (blocking) | ✅ | §65B, verdict/guilty/clean, AI-not-in-decider, INCONCLUSIVE gate |
| FastAPI API (upload/list/get/report + custody chain + demo seed) | ✅ | seeded-analyst auth stub |
| Next.js dashboard | 🟩 partial | Summary + explainable C2 candidates + SVG network graph + MITRE + §63 footer; **remaining tabs (timeline, report, upload, case-list) not built** |
| **Dynamic engine** (state machine, backends, network, Frida `hooks/*.js`, stimulator, normalizer) | 🟦 **code only, NOT run** | normalizer unit-tested vs fixtures |
| AI gateway (Bifrost → GPT-5.5 Pro, edges-only) | 🟦 code only | `AI_ENABLED` off by default; strictly-additive |
| Demo hero app + mock C2 | 🟦 code only | mock-c2 written by hand (agent's filter refused "C2 server") |

## Adversarial review = real value (the two bugs it caught)
Both **passed the modules' own tests** yet were real:
1. **ReDoS (HIGH)** in `ioc_extractor` `FIREBASE_RE` — quadratic backtracking; a 200 KB hostile asset took **140 s** (→ worker DoS). **Fixed** (lookbehind anchor): now linear, 200 KB = **44 ms**.
2. **Dead static IOCs (HIGH)** — `static_engine` called the extractor with the wrong signature (`extract_iocs` batch vs `extract_from(text, provenance)`), swallowed as `TypeError` → `iocs=[]`/`yield=0` on **every real APK**, *and* mislabelled that tool-failure as "obfuscated/evasion." **Fixed** + regression tests lock both.
3. **MITRE never wired (MEDIUM)** — `map_mitre` was called nowhere; `ScoreResult.mitre` was always empty. **Fixed** in the orchestrator.
4. **Private IPs as C2 (MEDIUM)** — emulator/internal IPs (`10.0.2.2`, `127.0.0.1`) would fire the direct-IP destination signal. **Fixed** (`_is_public_ip` guard) + regression test.

## Known refinements queued (from the verifier pass — not blockers, honestly logged)
- **AI narration output guard**: when `AI_ENABLED`, filter the LLM's text for forbidden labels (verdict/guilty/clean/§65B) before use. (AI is off by default, so latent.)
- **Normalizer dormancy invariant** (dynamic code, not run): a behaviourless run should always emit a degradation; ensure it does.
- **pcap**: client/server direction heuristic can flip without a SYN; TLS SNI only reads one segment (fragmented/ECH ClientHello missed); UDP excluded; `had_dns` uses a global resolved-set. All documented limitations.
- **mitre**: `load_catalog()` shallow-copies nested dicts; T1633 threshold (detection-alone) differs slightly from the scorer's detect-then-exit.
- **enrichment**: `bad_asn` ships an empty seed by design (deployer supplies MaxMind/RIR); reputation `Reputation.verdict` is indicator-level (LISTED/SUSPICIOUS/NEUTRAL), never the sample label.
- **ioc**: emits `wallet_eth` (add to the schema type comment); provenance carries derived `[scope=…]` tags.

## Deferred (needs you / a supervised session)
- **Live emulator detonation** — code written, never run (needs interactive AVD/SDK/Frida on a segmented Linux box; #1 risk).
- **Real-APK static smoke** — ✅ **done post-report**: ran the static engine on a real benign F-Droid APK (`org.fossify.notes`). It worked end-to-end and surfaced 3 IOC false-positive classes (SVG path data → "api keys", version examples → "public IPs", package paths → "domains"), all fixed with regression tests. Real-*malware* static + the calibration benchmark still pending the corpus download (AndroZoo/MalwareBazaar tooling now built).
- **Calibration benchmark** (the FP-rate-with-CI numbers) — needs the sample corpus; AndroZoo key pending your email; buildable from MalwareBazaar + F-Droid.
- **Hardened-tier**: SQLCipher at rest, runtime RBAC/case-ACLs, PAdES/RFC-3161 signing, the other dashboard tabs.

## Safety honoured all night
Branch-only, no force-push, `main` untouched. **Nothing risky executed**: no live emulator, no malware run, no sample downloads, no AndroZoo CSV download. `.env` values never modified (Bifrost/AI defaults went to `config.py` + `.env.example`). Honesty lints are blocking CI gates.

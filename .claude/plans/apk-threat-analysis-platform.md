# APK Threat Analysis Platform with C2 Detection — Build Plan (v3, twice-reviewed)

> Two adversarial review passes folded in. v1 was demoware; v2 fixed the positioning/legal/security *correctness*; **v3 fixes the three structural risks the second review still flagged critical: (1) the dynamic engine is the single point of failure and must be de-risked FIRST, (2) "measured FP-rate" is an overclaim — it's an internal benchmark, not a validated error rate, (3) scope/effort was never cut the way positioning was — apply a real demo-tier cut.** The strength to preserve: pervasive calibrated honesty. The trap to avoid: honesty in prose that leaks at the artifact level — enforce it in CI lints, not just narrative.

## Context

**What:** A web platform that runs automated **static + controlled dynamic** analysis of Android APKs to surface Command-and-Control (C2) infrastructure, malicious behaviour, and forensic artefacts — as **investigative leads for a human examiner**, never a self-certifying verdict. Output: an investigator dashboard + an **examiner's evidence package** supporting (not replacing) the certifying officer.

**Why / for whom:** **CIDECODE 2026** (CCITR + PES University + Karnataka CID Police). Judges ≈ 50% police investigators, 30% CCITR cybercrime-forensics, 20% academics. To this audience, **calibrated honesty reads as forensic maturity**; any overclaim is the thread an evaluator pulls to unravel the whole pitch. Design doc at `~/APK_Threat_Analysis_Platform_C2_Detection_Supporting_Document.md` (read-only). No code exists yet.

**Build context:** Full build now (hackathon re-run later), effectively solo (driving AI agents), macOS Apple Silicon dev machine.

### Demo-tier vs hardened-tier (the scope contract — read first)
The security/forensic *design* is production-grade; **this build demonstrates that design on the spine.** For each heavy capability we **ship the data model + design doc now and demonstrate a demo-tier version, deferring the hardened runtime to the roadmap** — stated plainly so the maturity message survives without a multi-month backlog:

| Capability | Demo-tier (this build) | Hardened-tier (roadmap) |
|---|---|---|
| Auth | one seeded login + deny-by-default; keep User/Role/Session models + RBAC permission matrix doc | runtime 4-role RBAC enforcement + case ACLs |
| Encryption | SQLCipher under one passphrase (argon2id); keep per-case-DEK design | per-case DEK/KEK wrapping, rotation, OS-keychain, crypto-shred runtime |
| Report signing | PDF + SHA-256 + self-signed demo cert (labelled as such) | PAdES/PKCS#7 + RFC 3161 with a CCA-licensed cert + trusted TSA |
| Dashboard | 5 tabs (Summary, C2 Candidates, Network Graph, Timeline, Report) | the other 8 tabs |
| Audit | hash-chain (cheap, on-narrative) + 2 seeded users | external anchor + auditor-role signing key |

### Honest positioning (governs every claim — enforce in CI, not just prose)
- Output is **investigative triage / leads requiring corroboration**. Top label is **"Investigative priority: CRITICAL,"** never "verdict" and never "guilty."
- The platform **supports** forensic process; it does **not** confer admissibility (that needs lawful seizure, human chain-of-custody, a **signed** BSA §63 certificate, and examiner testimony).
- Calibration numbers are a **"benchmark on an internal, non-representative evaluation set (N=X) — not a validated tool error rate,"** always with a Wilson/Clopper-Pearson **confidence interval**, never a bare percentage. Independent CFTT-style validation is a roadmap prerequisite for evidentiary use.
- Absence of observed behaviour ≠ benign → dormant/evasive/undetonated samples are **"inconclusive — possible evasion,"** never "clean."
- Reproducible **conclusion** (stable triage band + stable recovered-IOC set), not byte-identical artefacts; reproducible **environment** (pinned image hash, tool/rule versions, policy, window), not reproducible live-malware results.
- "Explainable" ≠ "validated." A precise-but-wrong number is more dangerous than honest uncertainty.

### Differentiators (v3 — staked on the single-shot recovery that survives real malware)
1. **Runtime endpoint recovery under obfuscation (the live differentiator).** Not the static-vs-dynamic *delta* (collapses on packed malware) and not beaconing periodicity (needs a long window real malware won't give). The win is **single-shot Frida recovery of the decrypted/resolved C2**: a **native `SSL_write`/`SSL_read` hook (reads plaintext before encryption — sidesteps cert pinning, TLS 1.3, ECH, and binds pid/fd/dst/plaintext authoritatively)**, plus `Cipher.doFinal`/`EVP_DecryptUpdate` config decryption, pre-encryption URL capture, native `getaddrinfo` DNS hooks, and second-stage `dex` pull. `static_extraction_yield` surfaces an empty static side as "obfuscated," so it never silently inflates the score.
2. **Examiner's evidence package** — custody-reconciliation worksheet, hashes, MITRE ATT&CK Mobile, and a **pre-filled, UNSIGNED BSA 2023 §63 worksheet** for the certifying officer to verify and sign.
3. **Pattern-gated commodity-channel detection** (Telegram/Discord/Firebase) + **plain-English summary** — high precision on un-obfuscated/relayed-direct usage; backed by a **brand-independent behaviour-level PII-exfil detector** so it isn't pure signature.
4. **Conjunctive scoring with an evidence-degraded escape hatch** — corroboration across independent classes to suppress false positives, **plus a single-class "HIGH — evasion-consistent" path** so the most-evasive (most-likely-malicious) samples aren't scored to zero.

---

## Architecture Overview

```
Next.js dashboard (5 demo tabs)  ── seeded login, deny-by-default
   │  REST + polling; OpenAPI → generated TS types; JobStatus state machine
FastAPI API
   ├─ Auth (User/Role/Session models; demo: 2 seeded users)
   ├─ Ingest & evidence (hash, provenance intake, tool-processing log, SQLCipher store)
   ├─ Job orchestrator ── Redis + arq; emulator owned by a SUPERVISOR process
   ├─ Pipeline: static → dynamic(CORE) → pcap → correlate+score → enrich → MITRE+coverage → package
   └─ Encrypted store + hash-chained audit (bound to authenticated user)
Detonation: SEGMENTED, FULLY-REVERTIBLE Linux VM — never the macOS dev/presenter box
```

### Tech stack (non-obvious calls)
Python **3.11** (not 3.14 — wheels); **androguard** (not MobSF); **scapy + tshark subprocess**; **Redis + arq** with a **supervisor-owned emulator**; **SQLite+SQLModel under SQLCipher**; **WeasyPrint** → PDF (+ self-signed demo cert, hardened-tier = PAdES/RFC3161); **license-clean IP→ASN** (deployer MaxMind key via geoipupdate, or RIR dataset — never bundle GeoLite2); Next.js 14 + shadcn/ui; react-force-graph-2d / vis-timeline / Recharts; **OpenAPI → openapi-typescript** for contract.

---

## Security, Privacy & Containment (design now; demo-tier runtime)

- **Auth/RBAC:** User/Role/Session models + a written **RBAC permission matrix** (roles × actions: view/upload/analyse/export/print/delete/crypto-shred/approve/read-audit) + **separation of duties** (analyst can't delete/shred own evidence; deletion needs supervisor; auditor read-only). Demo ships **2 seeded users** so the audit trail demonstrably distinguishes actors; runtime enforcement = hardened-tier.
- **Encryption:** SQLCipher + encrypted `./evidence/<case_id>/`. **Pipeline intermediates (raw.pcap, behavior.json, mitm logs, WeasyPrint temp, AVD userdata) written INSIDE the per-case encrypted boundary** on encrypted tmpfs with swap off — otherwise crypto-shred and storage-limitation are fiction. Design: per-case **DEK wrapped under a KEK** (independent, so crypto-shred is real) + a written **key-custodian / rotation / break-glass (Shamir-split)** model. Demo-tier: single passphrase-derived KEK, explicitly labelled **"single-operator trust model, NOT multi-analyst-isolating."**
- **Tamper-evident → tamper-resistant audit:** hash-chained events bound to an authenticated user, logging **read/export/print/delete**; **sign each chain-head with a key the analyst role cannot access** and anchor it periodically (reuse the RFC-3161 dependency); explicit append-only enforcement (DB trigger denying UPDATE/DELETE, or WORM dir). Verification must test the **insider case** ("edit an audit row → anchor fails"), not just "chain verifies."
- **Containment (verified, fail-closed):** **real malware NEVER on the macOS dev/presenter box — only a disposable, fully-revertible, L2/L3-segmented Linux VM** whose entire state is restored after each run (the demo uses self-authored benign apps, so this reconciles cleanly). Pre-detonation egress assertion **from inside the guest** (DNS to a non-sinkholed resolver, TCP canary on several ports, an **IPv6** probe) → **abort if any succeeds**; block IPv6 + non-proxy egress. The sinkhole's "continue" responses are a **covert-exfil channel** → rate-limit, log, never relay guest data anywhere real. Verify the detonation box **cannot reach the evidence store**.
- **Static-parse trust boundary.** `androguard` parses **100%-attacker-controlled bytes in the arq worker on the host — not the detonation VM** — so "safe because nothing executes" covers the app's *code*, not the *parser*. This is the asymmetry the rest of containment doesn't cover: it's the one hostile-input path sitting **on the evidence-store side, holding the SQLCipher key**, instead of behind the VM wall. Give the static engine the dynamic engine's invariant — **always emit a schema-valid result (possibly degraded/empty), never wedge the worker.** *Demo-tier (cheap, and needed anyway to survive the 100+-APK calibration gate):* parser in a **timeout + memory-capped (`setrlimit`) subprocess, network-off**; **decompression-bomb** (uncompressed size/ratio cap — a fast OOM can beat the wall-clock timeout) + **Zip-Slip** guards; a parse crash/hang → first-class degradation (`static_parse_failed`/`_timeout`) = **"inconclusive — possibly anti-analysis, route to dynamic," never "clean"** — and, **unlike** emulator-detect-then-exit, **not** scored as affirmative malice (ambiguous between anti-analysis, an aggressive packer, and plain corruption). *Risk, calibrated:* most-likely = **DoS** (zip/decompression bomb; malformed DEX/AXML/ARSC hang or OOM); conditional = **Zip-Slip** write primitive **only if** entries are extracted to disk by name (in-memory reads dodge it); tail = **RCE via a memory-unsafe native dep** — not androguard itself (pure Python) but `cryptography`/OpenSSL on cert parsing, or `lief` if adopted for `.so`. *Hardened-tier (roadmap):* full parser sandbox (seccomp/Landlock/container), a malformed-APK **fuzz corpus**, memory-safety review of native deps. (This is the well-established *class* of format-parser risk — do a 5-min androguard known-issues check when pinning the version, not an invented CVE.)
- **DPDP Act 2023:** add **processing-purpose + lawful-authority** fields to provenance intake (shown on every case + report cover); a short **exemption-vs-safeguard note** (which LE exemptions are relied on; which safeguards — reasonable security, purpose/storage limitation — still apply); a **PII data inventory** (fields, location, encryption status) so a breach is scopeable. Automated breach-notification + full DPIA = roadmap.
- **Supply chain:** hash-pinned deps (`uv lock` / `npm ci`), **SBOM with fail-on-critical vuln scan in CI**, IOC/blocklist feeds **versioned + checksummed** with a named trust anchor (or labelled "versioned+checksummed," not "signed"). Optional VT/AbuseIPDB off by default, consent-gated, never auto-submitting case-derived data.

---

## Forensic Positioning & Legal Framing (BSA 2023 §63)

- **BSA §63** (in force 1 July 2024) is operative; repealed IEA **§65B** appears ONLY in one footnote labelled "Legal lineage (historical, repealed)". **CI lint fails the build if "§65B"/"65B" appears on any generated artefact/UI/filename.**
- §63(4)(c)'s Schedule is a **two-part certificate — Part A** (signed by the person in charge of the device) **+ Part B** (signed by an **expert**, typically the CCITR examiner running the tool) → the tool emits a **pre-filled, UNSIGNED §63 worksheet** reproducing the amended-2024 **Part A + Part B** field schedule verbatim (device identity, hash value + algorithm [SHA-256/SHA-1/MD5], produced-from source, IST time), with **both** signature/designation/date blocks blank and a banner: **"NOT VALID UNTIL SIGNED — this software cannot self-certify under BSA §63(4)."**
- The in-tool trail is the **"Tool Processing Log / intra-tool custody."** Add a **custody-reconciliation worksheet (intra-tool segment only)** with a required **acquisition-method** field (surfacing "unknown" as a custody GAP) and a disclaimer that hash-at-seizure is **operator-asserted, tool-unverified**; render the hash check as **"asserted-vs-ingest integrity: consistent,"** never a green "chain-of-custody: verified."
- The PDF signature is **tamper-EVIDENCE only — NOT a legal attestation, §63 certificate, or identity proof** (demo uses a self-signed cert and says so).
- Deliverable = **"examiner's evidence package supporting the certifying officer"** + cover disclaimer.

---

## Module Details

### 1. Ingestion, Provenance & Evidence
Stream-compute MD5/SHA-1/SHA-256; encrypt+store original; capture provenance intake (FIR no., seizing officer, source IMEI, hash-at-seizure, **processing purpose, lawful authority, acquisition method**); reconcile asserted-vs-ingest hash; open a multi-exhibit `case`; append a hash-chained, user-bound "acquired" event.

### 2. Static Analysis Engine (`pipeline/static_engine.py`)
androguard metadata, signing cert (flags), permissions+severity+dangerous-combos, components (exported/guards/intent-filters), decoded manifest + file tree, **IOC extraction with provenance** (domains/IPs/URLs/emails/phones/wallets/Telegram tokens/Discord/Firebase/JWT/base64-recurse), packer/obfuscation score, YARA. **`static_extraction_yield`** (near-zero ⇒ "heavily obfuscated — rely on dynamic recovery," and an empty static set must NOT inflate dynamic-only scoring). **ABI pre-flight gate** (`lib/<abi>/`): native payload only `armeabi-v7a`/`x86` on an arm64 sandbox ⇒ `native_abi_unsupported` (may not detonate). Note honestly: **static Telegram-token extraction is the FIRST thing packers encrypt** — it's a bonus on the demo app, not a robust path on real malware (drop any "static token is more robust" claim). **Defensive parsing (host-side trust boundary):** androguard parses hostile bytes in the worker **on the host, not the detonation VM**; a parse crash/hang → `static_parse_failed`/`_timeout` **degradation = "inconclusive, possibly anti-analysis," NEVER "clean"** — full rationale, tiers, and the DoS/Zip-Slip/RCE taxonomy under *Static-parse trust boundary* in **Security, Privacy & Containment**.

### 3. Dynamic Analysis Engine — CORE (`engine/dynamic/`)
Instrumented AVD → emits `raw.pcap` + `behavior.json` (`behavior.v1`). Host-agnostic `EmulatorBackend` (`NativeHVFBackend` dev ↔ `LinuxKVMBackend` prod). State machine PROVISION→BOOT→INSTRUMENT→INSTALL→STIMULATE→CAPTURE→COLLECT→TEARDOWN. **Invariant: always return schema-valid `behavior.json` + closeable `raw.pcap`.**

- **Snapshot/CA contradiction resolved:** bake the mitm system-CA INTO the golden snapshot image, boot **read-only from the named snapshot** (`-no-snapshot-save`), and **verify the system-CA mount survives restore** as a provisioning check; **re-sync the guest clock** at provisioning (it freezes across snapshot restore — load-bearing for the timeline).
- **Native hook tier (the highest-leverage capability):** `SSL_write`/`SSL_read` on libssl/BoringSSL read **plaintext before encryption** → sidesteps cert pinning + TLS 1.3 + ECH and yields an **authoritative (pid, fd, dst, plaintext) binding** that is the **PRIMARY correlation key** in `normalizer.py` (time-correlation is fallback). Plus native `getaddrinfo`/DoH and `EVP_DecryptUpdate`. Java hooks (`ssl_unpinning.js`, `net_urls.js`, `crypto.js`, `dns_resolve.js`, `telephony.js`, `content_provider.js`, `dexload.js`, `misc.js`, `anti_evasion.js`) remain for Java-layer apps but are not the only path. Honestly document: statically-linked/Flutter BoringSSL with no Java hook point, plus detect-then-exit, native pinning, ECH/DoH, and wrong-ABI as **known coverage gaps**.
- **Network isolation:** `OFFLINE_SINKHOLE` (default) with the verified fail-closed egress assertion; smarter sinkhole returns plausible "continue" responses (rate-limited, logged, never relayed) so condition-gated payloads proceed; capture DNS/SNI "attempted contact, sinkholed" as a first-class result. `CONTROLLED_LIVE_EGRESS` = roadmap.
- **Coverage/dormancy logic:** emit `coverage` + `dynamic_confidence` (activities exercised, sensitive APIs reached, emulator-detection hooks fired). App launched + stimulated + **zero events ⇒ "possible sandbox evasion — inconclusive," never "clean" and never LOW (coverage-gated).** **Emulator-detection-then-exit scored as an evasion *indicator* (T1633) — raises suspicion, not automatic malice (banking/DRM/anti-cheat legitimately harden).**
- **Stimulation:** `pm grant`, uiautomator2 walk + monkey tail, console triggers (`sms send`/`geo fix`/`power`), broadcasts — timestamped. Window configurable; **default 5–10 min for real samples** (120s only for the deterministic demo); below 4 beacons ⇒ "periodicity inconclusive."
- **Lifecycle hardening:** detached **process group** + unique AVD name + ephemeral mitm/adb ports (bind-test before reuse); **reap by tracked qemu PID**; janitor at worker startup clears stale `*.lock`/`hardware-qemu.ini`/snapshot locks + `adb emu kill`; a **supervisor process (not the arq worker) owns the emulator**; arq timeout > Σ(stage timeouts)+teardown+revert budget; wall-clock watchdog.
- **`behavior.v1` correlation:** **primary link = native-hook (pid/fd/dst/plaintext) binding**; pcap↔mitm fallback by (dst host/SNI, IP, approx time) — NOT NAT-translated 5-tuple; Frida/logcat stamped with **host clock at receipt**; `rel_ts` marked **APPROXIMATE**. `degradations[]` distinguishes tool-FAILURE from malware-DORMANCY. Schema also carries `coverage`, `dynamic_confidence`, `static_extraction_yield`.

### 4. PCAP / Network Analysis (`pipeline/pcap_engine.py`)
Consumes `raw.pcap` (dynamic run **or** uploaded — **PCAP upload is an INGEST fallback only; it cannot produce live decryption**). DNS↔IP map, TLS SNI + cert, HTTP host/URI/UA, flows+timing+volume, dst→ASN/geo. Pattern-gated service detectors (Telegram only if bot-token+sendMessage+PII payload; Firebase only if Realtime-DB exfil write). Beaconing only when ≥4 connections, else "periodicity inconclusive." **Brand-independent behaviour-level PII-exfil detector:** small periodic POST of contacts/SMS/IMEI-shaped payloads (recovered via the native/pre-encryption hook) to ANY endpoint — the backstop when the C2 host is a relay/custom domain.

### 5. Correlation + C2 Scoring (`pipeline/correlator.py`, `c2_scorer.py`)
Classify endpoints `BOTH`/`STATIC_ONLY`/`DYNAMIC_ONLY` — **`DYNAMIC_ONLY` near-zero weight unless corroborated** (on packed malware everything is dynamic-only). Headline = native-hook-recovered decrypted/resolved endpoint. Scoring: **conjunctive** across {suspicious destination, suspicious payload, suspicious behaviour} with **per-signal caps**, **plus an "evidence-degraded" single-class HIGH path** ("HIGH — single-class, evasion-consistent": cleanest example = detect-then-exit) so evasive samples aren't zeroed. **≥2 independent classes is necessary, not automatically sufficient** (step-5 guards can pull it back down). Pattern-gated, not brand-gated. Allowlist → **category-aware base-rate prior** (score a fintech app against a fintech prior) + **corpus-independent reputation** (domain/cert age + prevalence via passive-DNS/CT; abstain offline). **"Endpoint never seen" is NEUTRAL, not positive** (novelty ≠ malice). DGA on eTLD+1 with CDN suppression = **weak/supporting only**, abstain when passive-DNS unavailable. Bands = investigative-priority tiers (**INCONCLUSIVE / LOW / MEDIUM / HIGH / CRITICAL**); **LOW is coverage-gated** — a dormant/zero-coverage run is INCONCLUSIVE, never LOW/clean. Destination-suspicion is **host-level** (bad ASN / direct-IP-no-DNS / DGA), never brand (`api.telegram.org` is not independently bad). **Calibration reported as an internal-eval-set benchmark with confidence intervals**, split **static-only (hundreds of APKs, cheap, no detonation)** vs **dynamic-confirmed (small N, labelled lab-validated)**, stratified by app category, on a held-out split, stamped with calibration date + corpus + rule/feed version. Beaconing is "computed when present," not a hero signal.

### 6. MITRE ATT&CK Mobile (`pipeline/mitre_mapper.py`)
Rule table → technique IDs with triggering evidence: T1437, T1646, T1582, T1417, T1430, T1636.x, T1407, T1481, T1426/T1422, **T1633 (incl. detect-then-exit as an evasion indicator, not automatic malice)**, T1626.001.

### 7. Enrichment (`pipeline/enrichment.py`)
License-clean IP→ASN; `bad_asns.json`; threat blocklist **split "general" vs "demo seed"** (demo C2 only in the seed, never presented as general detection); passive-DNS/CT reputation when available; VT off by default.

### 8. Evidence Package (`report/builder.py` + templates)
Jinja2 → HTML + PDF (self-signed demo cert, labelled). Sections: cover (case, examiner, UTC+IST, tool/rule versions, image hash, **processing purpose + lawful authority**), evidence ID + **custody-reconciliation worksheet ("asserted-vs-ingest integrity: consistent," acquisition-method, operator-asserted disclaimer)**, **Tool Processing Log** (hash-chained), **plain-English summary** + **"Investigative priority: CRITICAL"** (triage caveat), C2 findings (conjunctive/degraded score + signal breakdown + correlation class + **benchmark CI, not error-rate**), static + `static_extraction_yield`, network + beacon table, **coverage/dormancy statement** ("absence ≠ benign"), MITRE, **confidence & limitations + known coverage gaps**, **DPDP exemption-vs-safeguard note**, **unsigned BSA §63 worksheet** (not-valid-until-signed banner), artefact-hash appendix. Signature block states it's tamper-evidence only.

### 9. Dashboard (`frontend/`, 5 demo tabs)
Login (2 users) → case list → upload (live progress driven by an explicit **JobStatus state machine**: QUEUED/RUNNING-stage/PARTIAL/ABORTED-fail-closed/FAILED/DONE/INCONCLUSIVE) → `/case/[id]`: **Summary** (investigative-priority + coverage + triage caveat), **C2 Candidates** (explainability + benchmark CI), **Network Graph**, **Timeline** (rel_ts approximate), **Report**. Explicit **"inconclusive vs clean"** and **"tool-failure vs dormancy"** rendering — a "CLEAN" on a dormant sample would destroy the pitch. Built against a **fake backend emitting every job/degradation/dormancy state** before the real engine exists.

---

## Build Phases (v3 — dynamic engine de-risked FIRST)

**P0 — Foundation + demo app + the hard-time-boxed spike.** Pin 3.11; scaffold FastAPI+auth skeleton+SQLModel(+SQLCipher)+Next.js/shadcn+Redis+docker-compose; OpenAPI→TS; CI skeleton + the **§65B lint**. **Build `demo/fake-loan-app` + `demo/mock-c2` now** so the spike runs the real demo path and `crypto.js`/`SSL_write` hooks are designed against the app's actual cipher. **Pre-stage a Linux/KVM VM** and boot a hello-world AVD on it. **Week-1 spike, HARD go/no-go by day 5:** headless arm64 AVD under HVF → **CA baked in snapshot survives read-only reload (verified mount)** → app installs → **one decrypted HTTPS flow captured** (via `SSL_write`). Day-5 not green ⇒ **pivot the engine to the pre-staged Linux box**. Write the exact demo claim for each outcome (full decrypt / SNI+DNS only / IP+ASN only) up front.

**P1 — Freeze `behavior.v1` + static engine + tests.** Lock the schema. Ingest+provenance+hash+encrypted store+seeded auth; androguard static + `static_extraction_yield` + ABI gate; IOC regex; arq job + JobStatus state machine. **CI from here: scorer golden-fixtures, schema validation, IOC-regex units, one contract test, §65B lint.** ✅ Checkpoint: authenticated upload → static triage.

**P2 — PCAP engine (ingest path).** scapy/tshark (DNS/SNI/HTTP/flows/beacon) + license-clean ASN; Network tab + graph + timeline against the fake-backend states.

**P3 — Scorer + correlation + real-sample acquisition + anti-evasion target.** Conjunctive scorer + evidence-degraded path + category-aware prior + eTLD+1 DGA + behaviour-level PII-exfil backstop, built against **hand-authored (incl. NAT'd/skewed) `behavior.json` fixtures**. **Curate real samples NOW** (pre-screen 10–20 MalwareBazaar candidates with the ABI gate; hand-pick **N≥2 different families** — packed banker + SMS-stealer — that actually detonate in-window; lean DEX-only/Java-heavy). Acquire a known **evasive** sample as the `anti_evasion.js` regression target. Stand up the **segmented Linux detonation VM**.

**P4a — Minimum detonation (right after the spike, target end of week 2).** Boot snapshot, install hero APK, run `SSL_write` + `net_urls.js` + `crypto.js` + `ssl_unpinning.js`, emit `raw.pcap` + minimal `behavior.json` with the native-hook correlation binding. **This proves the live differentiator.**

**P4b — Full dynamic engine.** Supervisor lifecycle + janitor + fail-closed containment + coverage/dormancy + remaining hooks + native `getaddrinfo`/`EVP_Decrypt`. Wire into P2/P3 (schema frozen).

**P5 — Evidence package.** MITRE grid; WeasyPrint → PDF (self-signed demo cert); §63 worksheet; processing-log; limitations + benchmark-CI + dormancy + DPDP note.

**P6 — Demo polish + generality.** Capture golden PCAP/behavior; seed demo-seed blocklist; run the **calibration gate** (100+ benign static-only incl. same-category fintech/social + labelled malicious); offline airplane-mode dry-run; **lead the live demo with the real sample**, hero app as the deterministic backup.

**P7 — Roadmap.** LinuxKVMBackend prod, CONTROLLED_LIVE_EGRESS, runtime RBAC/case-ACLs, per-case DEK/KEK + crypto-shred + HSM/KMS, PAdES/RFC3161 + CCA cert + TSA, IdP, CFTT-style independent validation, the other 8 tabs, VT/AbuseIPDB, jadx, automated breach-notification/DPIA.

---

## Demo, Sample Data & Safety

**Hero sample (`demo/fake-loan-app`, built in P0):** self-authored benign app mimicking an Indian loan-fraud/SMS-stealer (CONTACTS/SMS/PHONE/LOCATION; reads contacts + **seeded fake** SMS; **beacons to a direct IP with no DNS on a low-reputation/bad-ASN host** (`demo/mock-c2`) so the DESTINATION line is *independently* bad, **and** exfils PII to a Telegram bot you own; decoy URL + runtime-resolved beacon). This makes the CRITICAL verdict rest on **3 genuinely independent lines** (bad-ASN destination + PII payload + collection behaviour), not on "Telegram = bad." The **deterministic backup**, not the lead.

**Demo narrative (~4 min, offline, screen-recorded backup):** **lead with the curated real sample** running the full pipeline → authenticated upload (2-user audit) → hashes + provenance + processing-log → plain-English summary + **"Investigative priority"** with triage caveat → the **native-hook-recovered decrypted C2** + extracted Telegram token/chat-ID → graph + timeline → **Generate Evidence Package** → PDF with the **unsigned §63 worksheet**. Hero app is the fallback if the venue/sample misbehaves.

**Generality (split into two gates):**
- **Functional gate:** N=1 end-to-end smoke (keep) — proves the pipeline runs.
- **Calibration gate:** **100+ benign static-only APKs (incl. same-category fintech/social) + a labelled malicious set**; report benchmark + CIs stratified by category; **2–3 third-party benign APKs must score LOW**; **N≥2 real malicious families must score MEDIUM+ on their true C2 WITHOUT pre-seeded IOCs**, and the report honestly states which samples the tool degrades on.

**Safety (hard rules):** **real malware NEVER on the macOS dev/presenter box** — only the segmented, fully-revertible Linux VM, reverted after every run; fail-closed egress assertion + IPv6 block + can't-reach-evidence-store check; sinkhole "continue" channel rate-limited/logged/never-relayed; samples password-zipped, gitignored, SHA-256 logged; demo app uses seeded fake PII only.

---

## Key Risks & Mitigations (top items)

| Risk | Mitigation |
|---|---|
| **Dynamic engine is the single point of failure / Apple-Silicon CA-survives-snapshot unproven** | P0 spike hard go/no-go day 5; resolve CA-in-snapshot + read-only boot + verified mount + clock resync; pre-staged Linux pivot; **P4a minimum detonation by week 2**; PCAP-upload is ingest-only |
| **"Measured FP-rate" overclaim (3 lenses)** | Relabel "internal-eval-set benchmark (N=X), not a tool error rate" + Wilson CIs; static-only (large N) vs dynamic-confirmed (small N); held-out split; category-stratified; CFTT validation = roadmap |
| **Single-shot misses evasive/gated/native-pinned/wrong-ABI → modal non-finding; conjunctive gate → false negatives** | Native `SSL_write` hook tier (single-shot, no periodicity); evidence-degraded single-class HIGH; score evasion as suspicion; curate generality samples; behaviour-level PII-exfil backstop |
| **Scope/effort never cut like positioning** | Demo-tier vs hardened-tier table; keep data model + design, defer runtime; 5 tabs |
| **Honesty leaks at artefact level** | CI lints (§65B, "verdict"→"investigative priority"); custody-reconciliation not "verified"; PDF = tamper-evidence; self-signed demo cert labelled |
| **Key mgmt single point / audit tamper-PROOF / RBAC unenforced** | Per-case DEK-under-KEK design + custodian/break-glass; intermediates inside encrypted boundary; chain-head signed by non-analyst key + anchored; RBAC matrix + SoD doc; 2 demo users; insider-tamper test |
| **Real malware on non-revertible Mac / covert sinkhole channel** | Hard rule: malware only on revertible segmented Linux VM; sinkhole rate-limited/logged/never-relayed; box can't reach evidence store |
| **Static parser eats hostile bytes beside the keys (no VM wall)** | Timeout + `setrlimit` subprocess (network-off); decompression-bomb + Zip-Slip guards; parse-fail → `static_parse_failed` degradation ("inconclusive," not "clean," not malice); full sandbox + fuzz corpus = roadmap |
| **Detection robustness (relay/MTProto/dictionary-DGA/native-pin/DoH)** | Behaviour-level PII-exfil backstop; corpus-independent reputation; category-aware base rate; document gaps; drop "static token more robust" |
| **DPDP beyond storage-limitation** | Processing-purpose + lawful-authority intake; exemption-vs-safeguard note; PII inventory |
| **Dynamic engine has weakest tests** | One-command detonation smoke; isolated egress/janitor unit tests; nightly soak (50+ jobs, kills at PROVISION/BOOT/CAPTURE); SBOM fail-on-critical |
| **Async/long-job UX drift; falsifiable "identical results"** | JobStatus state machine in OpenAPI + contract-test every enum + fake-backend dashboard + Playwright smoke; "reproducible conclusion" not "identical results" |

---

## Verification

1. **Static:** hero → correct package/cert, dangerous perms, Telegram token w/ provenance, `static_extraction_yield`; benign → LOW; feed a **zip-bomb + a malformed/truncated APK** → the static worker **survives** with a `static_parse_failed`/`_timeout` degradation (no crash, not "clean").
2. **Dynamic:** hero under `OFFLINE_SINKHOLE` → schema-valid `behavior.json` + tshark-readable `raw.pcap`; force Frida-attach failure → still PCAP+logcat (`degradations`=tool-failure); force dormant run → **"inconclusive — possible evasion," not clean**; `SSL_write` hook recovers one decrypted flow with the pid/fd/dst binding.
3. **Containment:** reachable canary makes the run **abort (fail closed)**; IPv6 blocked; detonation box **cannot reach the evidence store**.
4. **Scoring:** hero true C2 = CRITICAL (corroborated); benign fintech+analytics+CDN stays LOW; an evasive single-signal sample reaches **"HIGH — evasion-consistent"**; report shows **benchmark + CI**, not a bare FP-rate.
5. **Generality:** functional N=1 smoke green; **N≥2 real families score MEDIUM+ on true C2 without pre-seeded IOCs**; 2–3 third-party benign score LOW; report names degraded samples.
6. **Lifecycle soak:** 50+ jobs incl. kills at PROVISION/BOOT/CAPTURE → **zero orphaned qemu/mitmdump, zero wedged jobs, no stale-lock wedge**.
7. **Security:** unauth request rejected; DB/files unreadable without key; **edit an audit row → chain-head anchor fails**; two seeded users distinguished in the trail; PDF signature validates (labelled tamper-evidence); intermediates written inside the encrypted boundary.
8. **Report/legal:** PDF has hashes, processing-log, conjunctive findings + CI, MITRE, dormancy statement, DPDP note, **unsigned §63 worksheet** + banner; **§65B lint passes** (no stray "65B"); top label reads "Investigative priority," not "verdict."
9. **Reproducibility:** rerun the benign demo → **same investigative-priority band + same recovered-C2 set** (not byte-identical).
10. **CI:** scorer fixtures (hero→CRITICAL, benign→LOW), behavior.v1 schema, IOC regex, contract test, dynamic detonation smoke, egress/janitor unit tests, SBOM fail-on-critical, 5-tab Playwright smoke — all green.

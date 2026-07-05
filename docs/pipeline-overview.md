# Pipeline Overview — the whole flow, end to end

> **Start here.** This is the single map of how a seized Android app becomes a court-support evidence package. It stitches the four stage docs into one journey; each stage links to its own deep-dive (with the full legend + diagram):
> [`static-flow`](static-flow.md) · [`dynamic-flow`](dynamic-flow.md) · [`c2-scoring-flow`](c2-scoring-flow.md) · [`report-flow`](report-flow.md).
>
> Running example throughout: `RupeeQuick.apk` — **our benign demo stand-in** for a seized loan-fraud app (real seized malware runs the identical pipeline).

```mermaid
flowchart TD
    U["📥 INGEST — seized APK (+ optional PCAP)<br/>hash SHA-256/SHA-1/MD5 · provenance intake<br/>(FIR, seizing officer, purpose, lawful authority)"] --> ST

    subgraph S1["① STATIC — inspect WITHOUT running (safe)"]
        ST["unpack (ZIP) · manifest + dangerous perms · signer<br/>· IOCs from code/assets/.so · packer (apkid)<br/>· static_extraction_yield · ABI check"]
    end

    ST -->|"packed → 'MUST run it'"| DY
    ST -->|"static clues"| CO

    subgraph S2["② DYNAMIC — run it in a SEALED, revertible Linux VM (never the Mac)"]
        DY["fail-closed egress check · boot golden snapshot<br/>· Frida + 🤖 robot user + fake triggers<br/>· ⭐ SSL_write: recover the C2 BEFORE encryption<br/>· coverage / dormancy"]
    end

    DY -->|"raw.pcap + behavior.json<br/>(intended endpoints, egress contained)"| NE

    subgraph S3["③ NETWORK — parse the capture"]
        NE["DNS / TLS-SNI / HTTP · 5-tuple flows · beaconing<br/>· dst → ASN / geo (offline)"]
    end

    NE --> CO

    subgraph S4["④ CORRELATE & SCORE — the decider (deterministic, no LLM)"]
        CO["classify endpoints (BOTH / static-only / dynamic-only)<br/>· 3 INDEPENDENT lines: destination · payload · behaviour<br/>· conjunctive + evidence-degraded + coverage-gated<br/>· FP guards → Investigative priority"]
    end

    CO --> MI["🗺️ MITRE ATT&CK Mobile mapping<br/>(T1636 · T1646 · T1633 …)"]
    MI --> RE

    subgraph S5["⑤ EVIDENCE PACKAGE"]
        RE["plain-English verdict + why-breakdown + IOCs<br/>· UNSIGNED two-part BSA §63 worksheet (Part A + Part B)<br/>· signed PDF (tamper-evidence only)"]
    end

    RE --> OUT["📤 Examiner's evidence package —<br/><b>SUPPORTS</b> the certifying officer<br/>(NOT court-admissible by itself)"]

    style U fill:#1f2937,color:#ffffff
    style S1 fill:#0b3b2e,color:#ffffff
    style S2 fill:#0f172a,color:#ffffff
    style DY fill:#14532d,color:#ffffff
    style S3 fill:#1e293b,color:#ffffff
    style S4 fill:#3f0d0d,color:#ffffff
    style CO fill:#7f1d1d,color:#ffffff
    style RE fill:#78350f,color:#ffffff
    style OUT fill:#7c2d12,color:#ffffff
```

## The detailed combined diagram (every stage's sub-steps in one)

> The high-level map above, expanded — every stage's real sub-steps stitched into a single flow. (Each stage still has its own deep-dive doc with the full legend.)

```mermaid
flowchart TD
    U["📥 INGEST<br/>hash SHA-256/1/MD5 · provenance intake<br/>(FIR, officer, purpose, lawful authority)"] --> UZ

    subgraph S1["① STATIC — inspect without running (safe, deterministic)"]
        UZ["Unpack the ZIP (androguard)"]
        UZ --> M1["AndroidManifest.xml"]
        UZ --> M2["classes.dex"]
        UZ --> M3["res/ + assets/"]
        UZ --> M4["lib/*.so"]
        UZ --> M5["META-INF (v1) + APK Signing Block (v2/v3)"]
        M5 --> SG["Fingerprint & signer<br/>🚩 debug key / junk / signer≠brand<br/>💡 cert fingerprint → gang's other apps"]
        M1 --> PM["Permissions + dangerous combos<br/>🚩 SMS+Contacts · exported components"]
        M2 --> IO["Extract IOCs (code + assets + .so)<br/>base64-recurse · tag provenance"]
        M3 --> IO
        M4 --> IO
        M2 --> YR["YARA rules"]
        M4 --> YR
        IO --> HC{"Hiding check<br/>static_extraction_yield · apkid ·<br/>DexClassLoader / reflection"}
        HC -->|"packed / blind"| MR["🔒 'MUST run it' (never 'clean')"]
        HC -->|"readable"| CL2["clues captured"]
        M4 --> ABI{"ABI check"}
        ABI -->|"wrong CPU"| ABX["native_abi_unsupported"]
    end

    SG --> AGG["Static triage picture"]
    PM --> AGG
    YR --> AGG
    MR --> AGG
    CL2 --> AGG
    ABX --> AGG

    AGG -->|"'must run it'"| PV
    AGG -->|"static clues"| INV

    subgraph S2["② DYNAMIC — sealed, revertible Linux VM (never the Mac)"]
        PV["PROVISION<br/>fail-closed egress check → ABORT if it reaches the net<br/>· sinkhole (plays along) + proxy + recorder"]
        PV --> BT["BOOT golden snapshot (root + fake CA + Frida)"]
        BT --> IST["INSTRUMENT<br/>Frida hooks (⭐ SSL_write) + anti-evasion spoof"]
        IST --> INL["INSTALL the APK"]
        INL --> STM["STIMULATE<br/>🤖 robot user · pm grant · fake SMS / GPS / reboot"]
        STM --> CAP["CAPTURE (during stimulate)<br/>raw.pcap · DNS · ⭐ SSL_write plaintext (pre-encryption)<br/>· SMS/contact reads · decrypted configs · code-load"]
        CAP --> COL["COLLECT: raw.pcap + behavior.json + dumps"]
        COL --> TDN["TEARDOWN: revert VM to clean"]
    end

    TDN --> QE{"How did the run end?"}
    QE -->|"behaviour captured"| NE
    QE -->|"zero events"| DRM["⚪ INCONCLUSIVE — possible evasion (never 'clean')"]
    QE -->|"detected sandbox & quit"| EVI["🚩 evasion indicator (T1633)"]
    QE -->|"wrong ABI / recorder failed"| DEG0["degradation (partial, not 'clean')"]

    subgraph S3["③ NETWORK — parse the capture (raw.pcap or uploaded PCAP)"]
        NE["DNS / TLS-SNI / HTTP · 5-tuple flows ·<br/>beaconing (jitter) · dst → ASN / geo (offline)"]
    end

    NE --> INV
    DRM --> INV
    EVI --> INV
    DEG0 --> INV

    subgraph S4["④ CORRELATE & SCORE — deterministic, no LLM"]
        INV["Build endpoint inventory<br/>(referenced + attempted, egress contained)"]
        INV --> CLS{"Classify each endpoint"}
        CLS -->|"in code + attempted"| B1["BOTH"]
        CLS -->|"declared, unused"| B2["STATIC-ONLY (decoy)"]
        CLS -->|"attempted, not in code"| B3["DYNAMIC-ONLY (weak alone)"]
        B1 --> L3["3 INDEPENDENT lines"]
        B2 --> L3
        B3 --> L3
        L3 --> LD["🎯 DESTINATION<br/>bad ASN · direct-IP no-DNS · DGA"]
        L3 --> LP["📦 PAYLOAD<br/>contacts/SMS/IMEI-shaped body"]
        L3 --> LB["🎭 BEHAVIOUR<br/>harvest · over-broad perms · code-load"]
        LD --> SCR{"Conjunctive score (coverage-gated)<br/>+ per-signal caps"}
        LP --> SCR
        LB --> SCR
        SCR -->|"3 lines + auth binding + bad-host dest"| CRI["🔴 CRITICAL"]
        SCR -->|"≥2 lines (necessary, not sufficient)"| HI["🔴 HIGH"]
        SCR -->|"1 evasion-consistent (detect-then-exit)"| DG["🟠 HIGH — single-line (capped)"]
        SCR -->|"adequate coverage + ≤1 weak"| LM["🟢 LOW / 🟡 MEDIUM"]
        SCR -->|"dormant / zero-coverage"| IC["⚪ INCONCLUSIVE (never LOW / 'clean')"]
        CRI --> FG["FP guards: base-rate prior · CDN suppress ·<br/>novelty = neutral · reputation/DGA abstain offline"]
        HI --> FG
        DG --> FG
        LM --> FG
        IC --> FG
    end

    FG --> MIT["🗺️ MITRE ATT&CK Mobile<br/>T1636 · T1646 · T1633 …"]

    subgraph S5["⑤ EVIDENCE PACKAGE"]
        MIT --> RPT["Assemble report (Jinja2 → HTML + PDF)"]
        RPT --> SEC["Cover (purpose / lawful authority) · evidence ID + hashes<br/>· custody-reconciliation ('asserted-vs-ingest: consistent')<br/>· Tool Processing Log (hash-chained)<br/>· 'Investigative priority' + why-breakdown<br/>· coverage/dormancy · MITRE · limitations + DPDP"]
        SEC --> WKS["📄 UNSIGNED two-part BSA §63 worksheet<br/>Part A (officer) + Part B (expert)<br/>'NOT VALID UNTIL SIGNED'"]
        WKS --> SGN["Sign PDF (tamper-evidence only)<br/>+ log 'report generated'"]
    end

    SGN --> OUT["📤 Examiner's evidence package —<br/><b>SUPPORTS</b> the certifying officer<br/>(NOT court-admissible by itself)"]

    style U fill:#1f2937,color:#ffffff
    style S1 fill:#0b3b2e,color:#ffffff
    style S2 fill:#0f172a,color:#ffffff
    style S3 fill:#1e293b,color:#ffffff
    style S4 fill:#3f0d0d,color:#ffffff
    style S5 fill:#3b2a12,color:#ffffff
    style OUT fill:#7c2d12,color:#ffffff
    style CRI fill:#7f1d1d,color:#ffffff
    style MR fill:#78350f,color:#ffffff
    style DRM fill:#374151,color:#ffffff
    style IC fill:#374151,color:#ffffff
```

## Three principles that run through *every* stage

1. **Deterministic, no LLM in the decision path.** Every finding and score comes from code (regexes, rule tables, timing math) — reproducible and auditable. An LLM only ever *rephrases* the results into plain English; it never decides anything. (Where AI *does* add value — at the edges, never the core — is spelled out in [`ai-usage.md`](ai-usage.md).)
2. **Calibrated honesty (it's the credibility).** "Investigative **priority**," never "verdict/guilty." **Supports** the officer, never "court-ready." Benchmark **with a confidence interval**, never a bare error rate. Dormant/evasive → **"inconclusive," never "clean."** Reproducible **environment**, not live-malware results.
3. **Safety first.** Real malware runs **only** in a sealed, fully-revertible, network-segmented Linux VM (never the analyst's Mac), with a fail-closed egress check; the detonation box can't reach the evidence store.

## The `RupeeQuick` journey, end to end

**① Ingest.** The APK is hashed (SHA-256 anchors integrity; MD5/SHA-1 are lookup keys) and a provenance record is opened (FIR no., seizing officer, processing purpose, lawful authority).

**② Static** *(safe — nothing runs).* Unpack the ZIP; the manifest screams **`READ_SMS` + `READ_CONTACTS` + `SEND_SMS`** (a loan app has no honest reason to); the signer is a **debug key** and its fingerprint links other loan APKs. But the app is **packed**, so its clues are encrypted and `static_extraction_yield` is low → verdict: **"can't see inside — must run it."** → [details](static-flow.md)

**③ Dynamic** *(sealed Linux VM).* Boot a clean snapshot, attach Frida, and let a **robot user** drive it while faking an incoming SMS. The app wakes, harvests contacts + SMS, and tries to phone home — and the **`SSL_write` hook reads the plaintext *before* encryption**, recovering **both** the beacon to a **direct IP on a bad-ASN host (no DNS)** *and* the Telegram bot (token + chat-id). Egress is contained, so these are the **intended** endpoints, captured pre-encryption. Out come `raw.pcap` + `behavior.json`. → [details](dynamic-flow.md)

**④ Network + ⑤ Score.** The capture is parsed (DNS/SNI/HTTP, the no-DNS direct-IP flow), then the decider assembles **three genuinely independent lines**:
- 🎯 **Destination** — a **bad-ASN direct-IP** host (suspicious on the host alone, *not* because "Telegram is bad");
- 📦 **Payload** — contacts + SMS in the recovered plaintext;
- 🎭 **Behaviour** — content-provider harvesting + permissions with no functional need.

Three independent lines + the authoritative `SSL_write` binding → **Investigative priority: CRITICAL**, with every signal listed and a split benchmark + CI. (Had the app stayed dormant, it would read **INCONCLUSIVE**, never LOW.) → [details](c2-scoring-flow.md)

**⑥ MITRE.** The behaviours map to **T1636** (Protected User Data — contacts/SMS), **T1646** (Exfiltration Over C2), and, if it had bailed on the sandbox, **T1633** (Sandbox Evasion — an *indicator*, not automatic malice).

**⑦ Evidence package.** A plain-English **"Investigative priority: CRITICAL"** summary, the why-breakdown, the actionable **IOCs** (the bad-ASN C2 IP + the Telegram bot-token), and a **pre-filled, UNSIGNED two-part BSA §63 worksheet** (Part A: the officer in charge; Part B: the expert/examiner) — rendered to a signed PDF whose signature is **tamper-evidence only**. The package **supports** the officer; it does not make the evidence admissible by itself. → [details](report-flow.md)

**⑧ The investigator** reads the priority, acts on the IOCs (report/preserve the Telegram channel, subpoena the host, cross-link the signing cert to other cases), and — with the expert — verifies and signs the worksheet to carry it toward court.

## The four stages at a glance

| Stage | One line | Output | Deep-dive |
|---|---|---|---|
| **① Static** | Read the app's blueprint without running it; flag perms, signer, IOCs, and whether it's packed. | static findings + "must run it?" | [static-flow.md](static-flow.md) |
| **② Dynamic** | Detonate safely and **recover the C2 before encryption** (`SSL_write`); record what it does. | `raw.pcap` + `behavior.json` | [dynamic-flow.md](dynamic-flow.md) |
| **③+④ Correlate & Score** | Combine static + runtime into **independent lines**; conjunctive, coverage-gated, explainable score. | Investigative-priority + why | [c2-scoring-flow.md](c2-scoring-flow.md) |
| **⑤ Evidence package** | Turn it into the examiner's report + **unsigned two-part §63 worksheet**. | signed PDF (tamper-evidence) | [report-flow.md](report-flow.md) |

See the full build plan: [`.claude/plans/apk-threat-analysis-platform.md`](../.claude/plans/apk-threat-analysis-platform.md).

# Correlation & C2 Scoring — Flow

> This is the **decider**: it takes the clues from static analysis (see [`static-flow.md`](static-flow.md)) and the runtime evidence from dynamic analysis (see [`dynamic-flow.md`](dynamic-flow.md)) and answers the investigator's real question — **"is this app talking to a criminal's server, and how worried should I be?"**
>
> Think of a **careful detective**: they won't name a suspect on one flimsy clue (lots of honest apps use Firebase), so they wait for **several independent lines of evidence to point the same way**. But they also won't let a careful criminal walk free just because they left only **one** strong fingerprint.
>
> Like the other stages, this runs on **deterministic code** — a transparent scorecard, **no LLM guessing** — so every number can be shown to a judge and **re-computed to the same answer** on the same pinned inputs and rule/feed versions. (Offline that's exact; online reputation feeds are time-varying, so we pin their versions and claim a *reproducible conclusion*, not a byte-identical one.)

Running example: `RupeeQuick.apk` — **our benign demo sample that mimics a seized loan-fraud app** — after static + dynamic analysis.

```mermaid
flowchart TD
    SI["🧩 Static clues<br/>(from static-flow)"] --> INV
    DYN["📡 Runtime evidence<br/>(from dynamic-flow: SSL_write endpoints,<br/>behavior.json, raw.pcap)"] --> INV

    INV["<b>1 · Build the endpoint inventory</b><br/>list every server the app references<br/>or tried to contact (egress contained)"] --> CL

    CL{"<b>2 · Classify each endpoint</b>"}
    CL -->|"in code AND contacted/attempted"| BOTH["BOTH — hardcoded &amp; used"]
    CL -->|"in code, never attempted"| SO["STATIC-ONLY — dormant / decoy"]
    CL -->|"attempted, NOT in code"| DO["DYNAMIC-ONLY ⚠️ weak ALONE<br/>(packed apps make everything<br/>dynamic-only, incl. benign CDNs)"]

    BOTH --> EV
    SO --> EV
    DO --> EV

    EV["<b>3 · Gather evidence in 3 INDEPENDENT lines</b><br/>(different observations — signals about<br/>the SAME flow don't double-count)"]
    EV --> D1["🎯 DESTINATION (where)<br/>bad ASN · direct-IP no-DNS · DGA domain ·<br/>low domain/cert age &amp; prevalence · tunnel/dyn-DNS"]
    EV --> D2["📦 PAYLOAD (what data leaves)<br/>contacts/SMS/IMEI-shaped body to ANY<br/>endpoint · Telegram bot-token+sendMessage"]
    EV --> D3["🎭 BEHAVIOUR (how it acts on-device)<br/>content-provider harvest · over-broad perms ·<br/>runtime code-load · detect-then-exit (T1633)"]

    D1 --> SC
    D2 --> SC
    D3 --> SC

    SC{"<b>4 · Conjunctive score (coverage-gated)</b><br/>how many INDEPENDENT lines fired?<br/>+ did the run actually exercise the app?<br/>(per-signal caps: no single benign SDK<br/>can max out the score)"}
    SC -->|"all 3 lines + authoritative binding<br/>+ independently-bad destination"| CRIT["🔴 CRITICAL"]
    SC -->|"≥ 2 independent lines<br/>(necessary, not auto-sufficient)"| HIGH["🔴 HIGH"]
    SC -->|"exactly 1, evasion-consistent<br/>(detect-then-exit = T1633)"| DEG["🟠 HIGH — single-line,<br/>evidence-degraded (capped here)"]
    SC -->|"adequate coverage + ≤1 weak/benign line"| LOWMED["🟢 LOW / 🟡 MEDIUM"]
    SC -->|"dormant / zero-coverage run"| INC["⚪ INCONCLUSIVE<br/>'possible evasion' — never 'clean', never LOW"]

    CRIT --> G
    HIGH --> G
    DEG --> G
    LOWMED --> G
    INC --> G

    G["<b>5 · False-positive guards</b><br/>category-aware base-rate prior<br/>(score a fintech app vs a fintech norm) ·<br/>suppress CDN/analytics ·<br/>'never-seen = NEUTRAL, not bad' ·<br/>reputation &amp; DGA ABSTAIN when offline"] --> OUT

    OUT["<b>6 · Explainable result</b><br/>per-endpoint 'why' breakdown +<br/>📊 Investigative priority:<br/>INCONCLUSIVE · LOW → CRITICAL<br/>(a triage lead, NEVER 'guilty' / 'verdict')<br/>+ split benchmark with a confidence interval,<br/>NOT a validated error rate<br/>➡️ MITRE mapping + examiner's report"]

    style SI fill:#1f2937,color:#ffffff
    style DYN fill:#1f2937,color:#ffffff
    style DO fill:#78350f,color:#ffffff
    style CRIT fill:#7f1d1d,color:#ffffff
    style HIGH fill:#991b1b,color:#ffffff
    style DEG fill:#78350f,color:#ffffff
    style LOWMED fill:#14532d,color:#ffffff
    style INC fill:#374151,color:#ffffff
    style OUT fill:#7c2d12,color:#ffffff
```

## The one idea that makes this defensible: *independent lines*, not categories

The whole false-positive defence rests on one word — **independent**. It does **not** mean "three different columns"; it means **three genuinely non-overlapping observations**:

- **Destination** — *where* it connects (and is that host itself suspicious — bad ASN, direct-IP-no-DNS, DGA?),
- **Payload** — *what data* leaves the device,
- **Behaviour** — *how it acts on the device* (harvesting, permissions, code-loading, evasion).

**Signals about the same flow don't double-count.** If we saw one exfil POST, that's *one* line of evidence about *what left* — we don't also count it as "behaviour" just because sending is an action. And note the destination's *badness* has to come from the **host** (a bad ASN, a raw IP with no DNS), **not from a brand** — `api.telegram.org` is *not* independently bad; plenty of honest apps use it. This is the exact answer to the judge's question *"how do you know your classes aren't correlated?"*

## The mistakes this design is built to avoid (false alarms *and* false clears)

- **False alarm (wrongful suspicion).** A legitimate Indian fintech app *legitimately* talks to Firebase + analytics + a credit-bureau API. If any one of those alone could scream "CRITICAL," we'd point investigators at innocent developers. → **Fix: conjunctive scoring.** **≥ 2 independent lines is *necessary, not automatically sufficient*** to reach HIGH (the guards in step 5 can still pull it back down), and **no single signal can max out the score.**
- **False clear (letting a guilty app off).** The most dangerous malware is evasive and may leave only **one** strong clue. Zeroing it out because it's "only one line" would be the worst outcome. → **Fix: the evidence-degraded escape hatch.** The clean single-line case is **detect-then-exit (T1633)** — the app spots the sandbox and quits, one unambiguous observation — which can still reach **"HIGH — single-line"** (capped there, clearly labelled).
- **False clear #2 (the dormant sample).** If the app simply didn't do much in the sandbox, a naïve tool would score it LOW = "looks fine." → **Fix: coverage-gated scoring.** LOW is only available when the run **actually exercised the app**; a dormant / zero-coverage run is **INCONCLUSIVE ("possible evasion")**, never LOW and never "clean."

## How sure are we that two lines really agree? (the binding)

"Destination AND payload agree" only means something if we *know they belong to the same event*. Our [dynamic star trick](dynamic-flow.md) — the native `SSL_write` hook — binds them **authoritatively**: same process, same connection, same plaintext, captured together. When instead we stitch the network capture to decrypted traffic by **matching packet timings** (the fallback when the hook can't attach), the link is **approximate**. So a *"both fired"* backed by an authoritative binding counts for **more** than one inferred by timing — and the report says which it was. (That authoritative binding is also what tips a HIGH to CRITICAL.)

## Legend — each step in plain English

| Step | What happens | Why it matters |
|---|---|---|
| **1 · Inventory** | List every server the app *mentions in its code* and every server it *tried to contact* at runtime (egress was contained, so these are **intended/attempted** endpoints reconstructed pre-encryption, not confirmed live hits). | One combined view of "who does this app talk to?" |
| **2 · Classify** | Tag each as **BOTH** (in code and attempted), **STATIC-ONLY** (declared, never used → dormant/decoy), or **DYNAMIC-ONLY** (attempted but not in the code). | DYNAMIC-ONLY sounds damning, but on packed malware *everything* is dynamic-only — including benign CDNs — so it's **weak on its own** and needs corroboration. |
| **3 · Gather evidence (3 lines)** | For each endpoint, collect signals in three *independent* lines: **Destination** (*where* — is the host itself bad?), **Payload** (*what data leaves*), **Behaviour** (*how it acts on-device*). | Independence is the point — three *non-overlapping* observations agreeing is far stronger than one signal shouting (and doesn't double-count the same flow). |
| **4 · Conjunctive score (coverage-gated)** | Count how many *independent* lines fired, **and** whether the run exercised the app. **≥2** independent lines → **HIGH** (necessary, not auto-sufficient); **all three** + an authoritative `SSL_write` binding + an independently-bad destination → **CRITICAL**; exactly one evasion-consistent line (detect-then-exit) → **HIGH (evidence-degraded)**, capped; adequate coverage + ≤1 weak line → **LOW/MEDIUM**; **dormant / zero-coverage → INCONCLUSIVE** (never LOW/clean). | Suppresses false alarms, false clears, **and** the dormant-sample trap. |
| **5 · False-positive guards** | Score a fintech app against a **fintech norm** (base-rate prior), suppress known CDN/analytics endpoints, treat a **never-before-seen** endpoint as **neutral** (novelty ≠ malice), and **abstain** on reputation/DGA (weak/supporting signals) when offline. | Stops the long tail of legitimate SaaS from tripping the alarm. |
| **6 · Explainable result** | Emit a per-endpoint **"why" breakdown** and an **Investigative-priority** band (INCONCLUSIVE, LOW→CRITICAL), plus a split benchmark with a confidence interval. | An investigator sees *exactly why*, and can defend it — or overrule it. |

## Worked examples

**1 · RupeeQuick (our benign demo stand-in) → CRITICAL, honestly.** Three *non-overlapping* lines fire, and the destination is independently bad:
- 🎯 **Destination** (*where*): it beacons to a **direct IP with no DNS lookup, on a low-reputation / bad-ASN host** (its mock C2) — suspicious on the *host* alone, no brand needed.
- 📦 **Payload** (*what data leaves*): the `SSL_write` plaintext carries the victim's **contacts + SMS**, exfiltrated to a **Telegram bot** (token + chat-id recovered — the actionable IOC).
- 🎭 **Behaviour** (*how it acts on-device*): it **harvests** the SMS inbox and contacts via content providers and holds **SMS/contacts permissions a loan app has no functional need for** — the collection side, cleanly separate from the exfil above.

All three independent lines *and* the `SSL_write` authoritative binding *and* an independently-bad destination → **Investigative priority: CRITICAL**, every signal listed. *(Note: Telegram is the exfil channel — the destination-badness comes from the bad-ASN IP, not from Telegram being "bad.")*

**2 · A real-world *custom-C2* sample → still MEDIUM+, with no Telegram signature.** Most real malware doesn't use Telegram — it POSTs to its own server. Say the destination is a **brand-new domain** our reputation feed has never seen (→ *neutral*, not bad); the Telegram pattern never fires. Yet:
- 📦 the **brand-independent PII-exfil backstop** sees a **contacts/SMS/IMEI-shaped body POSTed to *any* endpoint** (recovered pre-encryption) — the *payload* line, no brand needed;
- 🎭 the **collection behaviour** (content-provider harvest + over-broad perms) fires the *behaviour* line.

Two independent lines → **MEDIUM+**, even though the *destination* is unknown. **This is the case that proves the tool isn't a Telegram-signature matcher** — it's how it scores the real families in the calibration gate.

**3 · A benign fintech app → stays LOW, also honestly.** It talks to Firebase + an analytics SDK + a KYC API — **third-party destinations a naïve tool might flag** — but:
- the **payload** is normal app telemetry, not your address book;
- the **behaviour** is ordinary;
- the **base-rate prior** knows fintech apps legitimately use these;
- so only *one* soft line is in play → it never reaches HIGH. **No false alarm.**

**4 · A dormant / evasive sample → INCONCLUSIVE, not LOW.** The app launches, the robot user pokes it, but almost nothing happens — maybe it detected the sandbox, maybe it needed a trigger we didn't hit. Because **coverage was inadequate**, we do **not** call it LOW ("looks fine"); we report **INCONCLUSIVE — possible evasion**, with the coverage number, so the investigator knows the run was inconclusive rather than exonerating.

## Staying honest (the output rules)

- The top label is **"Investigative priority: CRITICAL,"** never **"verdict"** or **"guilty."** It says *"examine this first,"* not *"this person is a criminal."* A human decides.
- **"Saw little" ≠ "clean."** A dormant / low-coverage run is **INCONCLUSIVE**, never LOW.
- Accuracy is a **benchmark on our internal evaluation set with a confidence interval — *not* a validated tool error rate — and reported *split in two, never blended*:** a cheap **static-only** benchmark (large N, hundreds of APKs) and a **dynamic-confirmed** one (small N, lab-validated), each category-stratified. Keeping them separate stops a tiny dynamic-confirmed N from hiding behind a big static-only N. (Independent lab validation is a prerequisite for evidentiary use — roadmap.)
- **Explainable ≠ validated.** Showing *why* we scored something isn't proof the score is right — a precise-but-wrong number is worse than honest uncertainty, so we show the evidence *and* the caveat.
- Offline, reputation and DGA checks **abstain** rather than guess — *"not in any database"* means **neutral, not clean**.

## What comes next

The scored, explained endpoints flow into the **MITRE ATT&CK Mobile mapping** (naming the techniques — e.g. **T1646** Exfiltration Over C2 Channel, **T1636** Protected User Data, **T1633** Virtualisation/Sandbox Evasion) and then the **examiner's evidence package** — the plain-English summary, the "why" breakdown, the IOCs (the bad-ASN C2 IP + the Telegram bot-token, or a custom C2 domain, to act on), and the unsigned two-part BSA §63 worksheet.

See the build plan (Module 5, "Correlation + C2 Scoring"): `.claude/plans/apk-threat-analysis-platform.md`.

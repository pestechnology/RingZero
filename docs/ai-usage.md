# Where AI fits in the pipeline — and where it must not

> **Companion to [`pipeline-overview.md`](pipeline-overview.md).** This doc answers one question: *given that the decision path is deterministic-by-design, where does AI actually add value?*
>
> The answer follows from a single rule already locked in [`CLAUDE.md`](../CLAUDE.md) and stated as principle #1 of the overview: **no LLM in the decision path.** Every finding and score comes from code (regexes, rule tables, timing math) so it is reproducible and defensible to a judge. AI therefore belongs at the **edges** of the pipeline — where the input is messy human-world stuff (UIs, documents, natural language) rather than a verdict — never at the **core** (④ Correlate & Score).

## The one-line test

Ask of any proposed AI use: **"if this hallucinates, what breaks?"**

- If the answer is *"the app detonates less / a summary reads worse / an examiner re-types a form"* → **safe to use AI** (it's an enhancement; the deterministic artefacts are unaffected).
- If the answer is *"the score changes / an IOC is wrong / the §63 worksheet says something false"* → **AI is forbidden here** (it's a credibility and courtroom liability).

Everything below is just this test applied stage by stage.

---

## High value — build these

### 1. VLM-driven robot user in ② DYNAMIC → STIMULATE  ⭐ *the single best insertion point*

**Where:** the 🤖 robot user inside the `STIMULATE` step ([`dynamic-flow.md`](dynamic-flow.md)).

**Problem it solves:** a scripted monkey-tester (random taps + `pm grant` + fake SMS/GPS/reboot) cannot get past a **login screen, a fake-KYC form, an OTP prompt, or a "grant accessibility" walkthrough** — and loan-fraud malware hides its payload behind exactly those gates. If the app never gets driven past the front door, it never phones home, and the `SSL_write` differentiator has nothing to recover.

**What AI does:** a vision-language UI agent loops *screenshot → decide next tap/scroll/entry → fill fields with the seeded fake PII → repeat*, navigating flows a script can't. It drives the app; it observes nothing about maliciousness.

**Why it's safe:** it touches **coverage**, not scoring. Coverage is the deterministic gate for CRITICAL-vs-INCONCLUSIVE, so a better robot user makes malware **detonate more often**, which makes the deterministic evidence (`SSL_write` plaintext, contact/SMS reads, beacons) **richer** — without ever influencing how that evidence is judged. This is the one place AI directly feeds the differentiator.

**Guardrails:** the agent only ever enters the **seeded fake PII**; it runs entirely inside the sealed, revertible Linux VM; its actions are logged into `behavior.json` as stimulation steps so coverage remains auditable ("what did we tap?").

### 2. Plain-English narration in ⑤ EVIDENCE PACKAGE  *(already sanctioned — extend it)*

Principle #1 already permits an LLM to *rephrase* results into plain English. Extend that permission to:

- **Narrative why-breakdown** — the deterministic scorecard rewritten for an Investigating Officer (not a reverse engineer): *"the app read your contacts and sent them to a server in [ASN] that it reached by raw IP with no DNS lookup — three independent signs, all pointing the same way."*
- **Kannada / Hindi officer-facing summary** — for Karnataka CID this is genuine operational usefulness, and it is pure translation of already-decided findings.
- Every AI-written sentence carries a visible label: **"AI-assisted narration — generated from the findings above; verify against them,"** and appears **nowhere inside the §63 worksheet.**

### 3. "Ask the evidence" examiner assistant  *(post-⑤, read-only)*

A grounded Q&A over the deterministic artefacts (`behavior.json`, the IOC set, the assembled report): *"which endpoint received the contacts?"*, *"when did the SMS read happen relative to the beacon?"*, *"list every direct-IP flow."* It answers **only** with citations back to the artefacts, changes nothing, and saves large amounts of examiner time. If it can't cite, it says so rather than guessing.

---

## Medium value — leads channel only  *(never feeds the score)*

These emit **investigative leads for a human to verify**, tagged as such. They live in the "leads" surface, not in any score-bearing signal.

### 4. Static ① — decompiled-code explanation
Around each IOC hit, an LLM annotates *what the surrounding method does* — *"this method base64-decodes the URL and POSTs the contacts cursor to it."* Label: **investigative annotation — verify in jadx.** The IOC itself still comes from the deterministic regex/extraction; AI only narrates the neighbourhood.

### 5. Static ① — brand-impersonation check
A vision model compares the app icon + label against known bank/lender branding — *"presents as KreditBee, signed by a debug key."* Emits a **lead**, not a signal, which keeps scoring **pattern-gated, not brand-gated** (a locked decision). A human decides whether the impersonation matters.

### 6. Ingest — provenance-intake parsing
An LLM extracts FIR number, seizing officer, seizure details from **pasted free-text or a scanned form** into the structured provenance record — **human confirms every field before save.** Cuts data-entry friction; touches no evidence and no hash.

### 7. Cross-case linking
Beyond the deterministic signing-cert-fingerprint match, semantic similarity of app names / descriptions / icons across past cases — *"6 prior loan apps with near-identical UI."* Surfaced as a **lead** for the examiner to corroborate.

---

## Where AI must NOT go  *(state this plainly, it's the credibility story)*

| Location | Why AI is banned here |
|---|---|
| ④ Scoring, endpoint classification, FP guards | Locked & deterministic — this *is* the reproducibility/defensibility argument. |
| ③ Network parsing | tshark/scapy produce hard facts; there's nothing fuzzy to improve. |
| 📦 Payload classification (the PAYLOAD line) | "contacts/SMS/IMEI-shaped body" is **score-bearing** — must stay regex/structural. |
| The §63 worksheet · custody / integrity language | A hallucination here is a **courtroom liability**; "asserted-vs-ingest: consistent" and the Tool Processing Log are deterministic strings, not prose. |

---

## Two cross-cutting guardrails  *(enforce in CI, per house style)*

1. **AI is a strictly-additive layer.** The pipeline must produce the **identical score and identical IOC set with AI disabled.** Make it a CI assertion: run a fixture with `AI_ENABLED=0` and `AI_ENABLED=1`, diff the scorecard + IOC set, fail the build on any difference. This is what lets us tell a court "the AI didn't decide anything" and prove it.
2. **Prefer a local / offline model option.** A forensic lab may be air-gapped, and the narration/robot-user layer should degrade gracefully (or run on a local model) when there's no network — consistent with the existing **"reputation/DGA abstain offline"** stance. Never send evidence contents to a third-party API without an explicit, logged, case-level opt-in.

---

## At a glance

| # | AI use | Stage | Feeds the score? | Failure mode if it hallucinates |
|---|---|---|---|---|
| 1 | VLM robot user | ② Dynamic | No — raises **coverage** | App detonates less (no false evidence) |
| 2 | Plain-English + Kannada/Hindi narration | ⑤ Report | No — rephrases | A sentence reads wrong (labelled, verifiable) |
| 3 | "Ask the evidence" Q&A | post-⑤ | No — read-only, cited | Says "can't cite" instead of guessing |
| 4 | Decompiled-code explanation | ① Static | No — **lead** | Wrong annotation, human verifies in jadx |
| 5 | Brand-impersonation check | ① Static | No — **lead** | False impersonation lead, human checks |
| 6 | Provenance-intake parsing | Ingest | No — human confirms | Mis-typed field, caught at confirm |
| 7 | Cross-case linking | post-⑤ | No — **lead** | Spurious link, examiner corroborates |
| — | Scoring / classification / FP guards | ④ Correlate | **N/A — AI forbidden** | — |
| — | §63 worksheet / custody language | ⑤ Report | **N/A — AI forbidden** | — |

**The through-line:** AI makes the malware *talk* (1), makes the results *readable* (2, 3), and gives the examiner *leads* (4–7) — but the verdict, the score, and the certificate stay 100% deterministic code. That separation is not a limitation to apologise for; it's the reason the output can support a forensic process at all.

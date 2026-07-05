# Static Analysis — Flow

> **Static analysis = inspecting the app *without running it*.** Like an airport X-ray of a sealed package: you see what's inside, but nothing executes — so this phase is **safe in the way that matters: the malware's payload can never fire.** (We still treat the file as hostile input and parse it defensively — a malformed APK or zip-bomb can target the *parser* itself.) It runs entirely on **deterministic code** (regexes, rule tables, lookups) — **no AI/LLM makes any decision here**, so every result is reproducible and auditable.

Example sample used below: `RupeeQuick.apk` — **our benign demo stand-in** that behaves like a seized loan-fraud app (real seized malware runs through the identical pipeline).

```mermaid
flowchart TD
    A["📱 APK under analysis<br/>(RupeeQuick — benign demo stand-in)"] --> B["<b>Step 1 — Unpack</b><br/>an APK is just a ZIP; open it<br/>(androguard)"]

    subgraph INSIDE["What's inside the APK"]
        C1["AndroidManifest.xml<br/>(ID card + permission list)"]
        C2["classes.dex<br/>(the program code)"]
        C3["res/ + assets/<br/>(configs, hidden files)"]
        C4["lib/*.so<br/>(native code)"]
        C5["META-INF (v1 sig) +<br/>APK Signing Block (v2/v3)"]
    end

    B --> C1 & C2 & C3 & C4 & C5

    C5 --> D["<b>Step 2 — Fingerprint & signer</b><br/>SHA-256 hash → known-file lookup<br/>(MalwareBazaar: already-known malware?)<br/>+ read the signing certificate<br/>🚩 debug key / junk identity /<br/>signer ≠ the brand it claims<br/>(every app is self-signed → that alone<br/>means nothing)<br/>💡 cert fingerprint links the gang's other apps"]

    C1 --> E["<b>Step 3 — Read the ID card</b><br/>permissions + dangerous COMBOS<br/>🚩 SMS + Contacts in a loan app"]
    C1 --> E2["Exported components<br/>(open doors other apps can knock on)"]

    C2 --> F["<b>Step 4 — Extract clues (IOCs)</b><br/>scan code + config (assets/) +<br/>native libs (lib/*.so) — malware hides<br/>C2 strings in .so to dodge scanners;<br/>peel nested base64/encoding layers.<br/>Find: domains, IPs, URLs, phone #s,<br/>Telegram/Discord tokens, wallets, keys<br/>— each tagged WHERE found (provenance)"]
    C3 --> F
    C4 --> F

    C2 --> G["<b>Step 6 — YARA rules</b><br/>match against known-malware<br/>fingerprints (like AV signatures)"]
    C4 --> G

    F --> H{"<b>Step 5 — Hiding check</b><br/>how much did we recover?<br/>(static_extraction_yield)<br/>+ packer/obfuscator? (apkid)<br/>+ runtime code-loading?<br/>(DexClassLoader / reflection)"}
    H -->|"Blind / packed / loads-at-runtime"| H1["🔒 Static can't see inside<br/>Flag: 'MUST run it dynamically'<br/>(never call it 'clean')"]
    H -->|"Readable"| H2["✅ Clues captured"]

    C4 --> ABI["<b>Step 5b — ABI check</b><br/>does the native code's CPU type<br/>match our sandbox?<br/>if not → native_abi_unsupported<br/>(predicts the dynamic run may fail)"]

    D --> R["<b>Step 7 — Aggregate</b><br/>Static triage picture<br/>(clues + hiding & dynamic-readiness flags)"]
    E --> R
    E2 --> R
    G --> R
    H1 --> R
    H2 --> R
    ABI --> R

    R --> Z["➡️ Hand off to <b>DYNAMIC analysis</b><br/>+ Correlation & C2 scoring<br/>(watch what it actually DOES).<br/>IOC reputation runs here (ThreatFox /<br/>URLhaus) and abstains offline:<br/>'not in any DB = neutral, not clean'"]

    style A fill:#1f2937,color:#ffffff
    style B fill:#334155,color:#ffffff
    style R fill:#334155,color:#ffffff
    style Z fill:#7c2d12,color:#ffffff
    style H1 fill:#78350f,color:#ffffff
    style H2 fill:#14532d,color:#ffffff
    style ABI fill:#78350f,color:#ffffff
    style INSIDE fill:#0f172a,color:#ffffff
```

## Legend — each step in plain English

| Step | What happens | Why it matters | Example output (`RupeeQuick`) |
|---|---|---|---|
| **1 · Unpack** | Open the APK (it's a ZIP) and read its known internal files. | Nothing runs → the malware's payload can't fire. | manifest, `classes.dex`, assets, native libs, signature |
| **2 · Fingerprint & signer** | SHA-256/SHA-1/MD5 hashes (SHA-256 = the **integrity anchor**; MD5/SHA-1 are collision-broken, kept only as malware-DB lookup keys) + a **known-file lookup** vs MalwareBazaar; read the signing certificate. | The hash is later reconciled *asserted-vs-ingest: consistent* (it can't prove the file was untouched *before* we received it); the lookup asks *"already-known malware?"* — a **miss means unknown, not clean**, and offline it **abstains**. **Every Android app is self-signed**, so that alone means nothing — the real flags are a **debug key** (`CN=Android Debug`), a **junk/anonymous identity**, or a **signer that doesn't match the brand**. The cert fingerprint also **links the same gang's other apps** (family pivot). | Debug-signed 🚩 + fingerprint matches 3 other loan APKs |
| **3 · Read the ID card** | List permissions; flag dangerous **combinations**; note exported components. | A loan app reading SMS + contacts has no honest reason to. | `READ_SMS`+`READ_CONTACTS`+`SEND_SMS` 🚩 |
| **4 · Extract clues (IOCs)** | Scan the code, **config files (`assets/`)** *and* **native libraries (`lib/*.so`)** for clues, peeling nested base64/encoding layers. Tag each with where it was found. | Malware hides C2 strings in native libs and encoded blobs to beat simple scanners. *But real packed malware **encrypts** these strings, so static often finds little — that's expected, and exactly why we recover them dynamically; the plaintext `.so` hit is a property of our demo app.* | Telegram bot token (in a `.so`) + `api.rupeequick.in` *(demo-app property)* |
| **5 · Hiding check** | Measure how much we recovered (`static_extraction_yield`); detect packers/obfuscators (**apkid**); spot runtime code-loading (`DexClassLoader`/reflection). | If the app is packed or loads code at runtime, static is blind → we say "must run it," never "clean." | packed → must run dynamically |
| **5b · ABI check** | Check whether the native code's CPU type matches our sandbox. | Predicts whether the dynamic run will even work; if not → `native_abi_unsupported`, flagged honestly (not faked). | arm64 present → OK to detonate |
| **6 · YARA rules** | Compare files against a rulebook of known-malware patterns. | Strong corroboration when it hits. | matches an SMS-stealer family |
| **7 · Aggregate** | Combine everything into a first triage picture (+ hiding & dynamic-readiness flags) and hand off. | Sets up dynamic analysis + C2 scoring. | "disguised loan app, high-risk perms, packed, Telegram token" |
| **(safety) Parse failure** | If a malformed APK / zip-bomb makes the parser crash or time out, emit a `static_parse_failed` / `_timeout` **degradation** (the parser runs sandboxed with limits). | *"Inconclusive — possibly anti-analysis,"* routed to dynamic — **never "clean"** (and *not* scored as malice). | hostile file → degradation, worker survives |

> **Two different "database" lookups — don't conflate them.** The **file hash** is checked in Step 2 (*"is this exact app already known malware?"* → MalwareBazaar). The **IOCs** (domains/IPs) are checked **downstream**, after static + dynamic findings are combined (*"is this destination known-bad?"* → ThreatFox / URLhaus) — so it also checks the C2 we recover at runtime. That check **abstains offline**: *a destination in no database is **neutral, not clean*** — a brand-new C2 won't be in any feed yet. Same honesty rule as Step 5.

## What static analysis **cannot** do (→ why we then run it dynamically)

- It can't watch the app **actually steal** contacts/SMS and send them out.
- It can't catch a C2 server the app only contacts **while running** (Step 5's packer/`DexClassLoader` flags are exactly the "this is hidden — must run it" signal).
- If the clues are **encrypted**, static reads gibberish — they're only decrypted in memory at runtime.

That's the job of **dynamic analysis** (safely running the app in a sandboxed fake phone and recording what it does). See the build plan: `.claude/plans/apk-threat-analysis-platform.md`.

# Dynamic Analysis — Flow

> **Dynamic analysis = safely *running* the app and watching what it does.** Static analysis (see [`static-flow.md`](static-flow.md)) reads the blueprint; dynamic analysis is the sealed **test chamber** where we let the app actually run — and catch it stealing data and phoning home.
>
> **"Does someone have to sit and watch it?" — No.** A robot does. An **automated "user"** taps through the app and fakes real-world triggers (an incoming SMS, a GPS location, a reboot) to wake the malware, while a **silent recorder** logs every action. A human only reads the report at the end.
>
> **Safety first:** real malware runs **only inside a sealed, throwaway Linux virtual machine with no real internet — never on the analyst's Mac** — wiped back to clean after every run. *(The benign demo app is harmless, so it can run on the Mac's own built-in emulator; only real malware needs the sealed Linux VM.)* It all runs on **deterministic code** — no LLM decides anything here.

Continuing the example: `RupeeQuick.apk` — **our benign demo stand-in for a seized loan-fraud app** — which static analysis flagged as *"packed — must run it."*

```mermaid
flowchart TD
    IN["📥 From static: 'packed — MUST run it'<br/>(RupeeQuick.apk)"] --> P

    subgraph SEALED["🧱 Sealed, revertible Linux VM — NEVER the analyst's Mac"]
        P["<b>1 · PROVISION</b><br/>fail-closed egress check —<br/>if the sandbox can reach the real<br/>internet, ABORT.<br/>start fake-internet sinkhole (plays along)<br/>+ proxy + recorder"]
        P --> B2["<b>2 · BOOT</b><br/>start the fake phone (emulator) from a<br/>clean golden snapshot<br/>(root + fake CA + Frida pre-installed)"]
        B2 --> INS["<b>3 · INSTRUMENT</b><br/>attach Frida = the silent recorder<br/>(incl. the SSL_write hook)<br/>+ spoof the 'this is an emulator' tells"]
        INS --> I4["<b>4 · INSTALL</b> the APK"]
        I4 --> ST["<b>5 · STIMULATE</b><br/>🤖 robot user (uiautomator2 + monkey)<br/>grant its permissions + fake triggers:<br/>incoming SMS, GPS fix, reboot<br/>— to wake gated malware"]
        ST --> CAP["<b>6 · CAPTURE</b> (runs during step 5)<br/>• packets → raw.pcap (tcpdump)<br/>• DNS lookups (the intended domain)<br/>• decrypted HTTP (mitmproxy)<br/>• ⭐ SSL_write: read plaintext BEFORE<br/>encryption — sidesteps pinning / TLS 1.3 / ECH<br/>• SMS/contact reads, decrypted configs,<br/>runtime code-loading, screenshots"]
        CAP --> COL["<b>7 · COLLECT</b><br/>raw.pcap + behavior.json (timeline, approx)<br/>+ screenshots + pulled 2nd-stage code"]
        COL --> TD["<b>8 · TEARDOWN</b><br/>kill emulator + REVERT the VM to clean"]
    end

    TD --> Q{"How did the run end?"}
    Q -->|"Behaviour captured"| OUT
    Q -->|"Poked but ZERO events"| DORM["⚠️ 'inconclusive — possible evasion'<br/>NEVER 'clean'"]
    Q -->|"Spotted the sandbox & quit"| EVA["🚩 evasion indicator (MITRE T1633)<br/>— raises suspicion, not innocence"]
    Q -->|"Wouldn't run (wrong CPU type)"| ABIX["⚠️ native_abi_unsupported<br/>(predicted in static, flagged honestly)"]
    Q -->|"Recorder failed (Frida/capture)"| TF["⚙️ tool-FAILURE degradation<br/>(partial run) — NOT dormancy,<br/>NOT clean"]

    DORM --> OUT
    EVA --> OUT
    ABIX --> OUT
    TF --> OUT

    OUT["📤 raw.pcap + behavior.json<br/>➡️ Correlation & C2 scoring<br/>⭐ headline: the C2 SSL_write recovered<br/>(RupeeQuick → Telegram bot)"]

    style IN fill:#1f2937,color:#ffffff
    style SEALED fill:#0f172a,color:#ffffff
    style CAP fill:#14532d,color:#ffffff
    style OUT fill:#7c2d12,color:#ffffff
    style DORM fill:#78350f,color:#ffffff
    style EVA fill:#78350f,color:#ffffff
    style ABIX fill:#78350f,color:#ffffff
    style TF fill:#78350f,color:#ffffff
```

## The star trick: read the data *before* it's encrypted

Malware encrypts its traffic (HTTPS) so eavesdroppers — including us — can't read where the stolen data goes. An ordinary proxy-with-CA can actually read plain TLS (even TLS 1.3) fine — but **certificate pinning** (and ECH) shuts that down. So instead of fighting the encryption, we grab the data **one step earlier** — at the exact moment the app hands its message to the encryption function (`SSL_write`), **before it's scrambled**. Reading pre-encryption **sidesteps pinning, TLS 1.3 and ECH all at once**, and gives us the plaintext **and** an **authoritative** link of *which app → which connection → what it sent*. This single-shot recovery is the tool's **core differentiator**: it works on a single run, with no need to catch a repeating "beacon."

**What "destination" means in our default sealed mode.** By default we detonate offline (`OFFLINE_SINKHOLE`), so the sample never reaches the real internet — which means we recover the **intended** destination, reconstructed from the pre-encryption plaintext (the `Host:` header, bot token, chat-id, URL path) plus the app's own DNS lookup — **not a confirmed live IP**. That distinction is both honest and, for the common case, plenty:

- **Telegram / Discord commodity channels** are *fully* identified offline — the actionable evidence *is* the bot token + chat-id, and that sits right in the plaintext. No live IP needed.
- A **custom-domain / IP C2** gives us the intended domain offline; confirming its live IP, hosting and country (what reputation enrichment wants) needs the authorised *controlled-live-egress* mode (roadmap). Until then that enrichment correctly **abstains** — a destination in no database is *neutral, not clean*.

## Legend — each step in plain English

| Step | What happens | Why it matters |
|---|---|---|
| **1 · Provision** | Spin up the sealed VM; **fail-closed egress check** (if the sandbox can reach the real internet → abort); start the fake-internet **sinkhole**, proxy, and packet recorder. | Containment is *verified*, not assumed. The sinkhole even **plays along** with plausible "keep going" replies (rate-limited, logged, never relayed to anyone real) so server-gated malware proceeds past its check. |
| **2 · Boot** | Start the fake phone (Android emulator) from a **clean golden snapshot** that already has root + our fake certificate + the recorder. | Every sample starts from a bit-identical clean state → a **reproducible starting *environment*** (the environment is reproducible; live-malware *results* are not). |
| **3 · Instrument** | Attach **Frida** (the silent recorder) and its hooks — including the `SSL_write` plaintext hook — and spoof the tells that reveal it's an emulator. | Sets the traps *before* the app runs, so we catch the very first thing it does. |
| **4 · Install** | Install the APK. | — |
| **5 · Stimulate** | The **automated robot user** (uiautomator2 taps + monkey) explores the app, **grants the permissions it requested**, and fires **fake triggers** — incoming SMS, GPS fix, reboot. | Much malware only acts on a trigger, so we manufacture them. Granting perms matters too: without them the app can't read SMS/contacts and would look **falsely dormant**. Real samples get a **5–10 min** window (the deterministic demo needs only ~2 min). |
| **6 · Capture** *(runs during step 5)* | Record **everything**: packets → `raw.pcap`; the app's **DNS lookups** (intended domain); decrypted HTTP; the **`SSL_write` plaintext**; SMS/contact reads; decrypted configs; runtime code-loading; screenshots. | This is the evidence — *what* it stole and *where* it tried to send it. |
| **7 · Collect** | Gather `raw.pcap` + `behavior.json` (the action timeline — **times approximate**) + screenshots + any pulled second-stage code. | The two artefacts the rest of the pipeline consumes. |
| **8 · Teardown** | Kill the emulator and **revert the VM to clean**. | No residue carries into the next case. |

*(Why "times approximate": the emulator's clock freezes while it's paused/snapshotted and is re-synced when the run starts, so event timings are close but not court-exact — the report says so.)*

## Staying honest (the same rules as static)

- **Saw nothing? → "inconclusive — possible evasion," never "clean."** A dormant or undetonated sample is *not* proof of innocence.
- **Detected the sandbox and quit? → an evasion *indicator* (MITRE T1633) that raises suspicion — not proof of innocence, and not automatic guilt** (some banking/DRM/anti-cheat apps legitimately harden against emulators, so it's weighed, not treated as a verdict).
- **The `SSL_write` hook isn't magic — its gaps are stated plainly:** statically-linked or Flutter/BoringSSL builds with no Java hook point, DoH/ECH, native pinning we can't unpick, and wrong-ABI samples that won't run can all leave us with only the encrypted-beacon-to-an-IP fallback. We say so rather than oversell the differentiator.
- **Wouldn't run (wrong CPU type)? → `native_abi_unsupported`, flagged honestly** (predicted back in static analysis).
- **"Our recorder failed" vs "the app did nothing"** are labelled **separately** (`degradations[]` = *tool-failure* vs *dormancy*) — a Frida-attach or capture failure yields a **partial run**, never a "clean."
- **The invariant:** the engine **always** emits a valid `behavior.json` + a closeable `raw.pcap`, even on a partial or failed run — it never silently wedges.

## What comes next

`raw.pcap` + `behavior.json` flow into **Correlation & C2 scoring**. The **headline is the C2 we recovered at runtime** — the Telegram bot (token + chat-id) that `SSL_write` caught — which **stands on its own**, even when the sample is so heavily packed that static analysis found nothing to compare against (the common case on real malware).

On an *un-obfuscated* sample there's a **bonus**: the runtime destination openly **contradicts** what the code claimed —

> RupeeQuick's *code* named `api.rupeequick.in`, but at runtime it **tried to ship** your SMS to a **Telegram bot** (egress contained — captured pre-encryption).

— a vivid corroborating flourish, *not* the load-bearing evidence. Either way, the result is the explainable **"Investigative priority"** rating in the examiner's report.

See the build plan (Module 3, "Dynamic Analysis Engine — CORE"): `.claude/plans/apk-threat-analysis-platform.md`.

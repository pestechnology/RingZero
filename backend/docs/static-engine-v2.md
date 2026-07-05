# Static Analysis Engine v2 (`sa2.0`)

> Deterministic, defensive, honest — same philosophy as v1, materially deeper coverage.
> Every new signal is a **lead / capability / hint for a human examiner**, never a verdict.

## Why

The v1 static engine was solid on plumbing (never crashes on hostile input, well-calibrated IOC
extractor, honest framing) but shallow on **capability**: packer detection was ~18 hardcoded
substrings, `yara-python` was a dependency that the static path never used, native `.so` files
were read only for their ABI, and deobfuscation stopped at recursive Base64. `sa2.0` closes those
gaps with high-value, testable additions and moves the signature tables into data files.

## What changed, by area

### 1. Packer & obfuscation detection (was weakest)
- **Data-driven signatures** — `app/data/packer_signatures.json` (32 documented packer/RASP
  library names; an analyst adds a packer by editing JSON, not engine code).
- **YARA** — `rules/*.yar` compiled and scanned over DEX + native `.so` + staged code-assets
  (`app/pipeline/yara_engine.py`). Graceful: no YARA / bad rule file ⇒ `[]`, never a crash.
- **Entropy** — byte-level Shannon entropy of DEX / `.so` / staged assets
  (`app/pipeline/binutils.py`); a high-entropy DEX or `.dat` is a compression/encryption/packing
  hint. Media assets are excluded to avoid false positives.
- **Identifier obfuscation** — fraction of *app* classes machine-renamed to 1–2-letter names
  (ProGuard/R8/DexGuard), framework packages excluded (`app/pipeline/dex_deep.py`).
- **Combined score** — `_score_obfuscation()` adds YARA-packer, entropy and identifier-obfuscation
  on top of the (test-locked) `assess_packer` base, capped at 100. `StaticResult.yara_hits` and
  `StaticResult.entropy` are now populated.

### 2. Deeper DEX analysis
The DEX **string pool stores type descriptors** (`Ljavax/crypto/Cipher;`) and method names
(`getDeviceId`) as strings (verified on real APKs), so `dex_deep.detect_suspicious_apis()` matches a
curated, **high-signal** table (`dex_api_signatures.json`) over the full pool — runtime code
loading, reflection tampering, `ProcessBuilder`/shell, device-identity reads, SMS/contacts/call-log
access, overlays, device-admin — without the cost of a cross-reference graph. Populates
`StaticResult.suspicious_apis`. Ubiquitous-but-benign APIs (Cipher, Runtime, `addView`,
`getPackageInfo`, `loadLibrary`) are **deliberately excluded** to preserve precision.

### 3. String deobfuscation
`app/pipeline/deobfuscate.py` adds **hex** and **single-byte XOR** recovery on top of v1's Base64
recursion. **Precision over recall**: XOR brute force only emits *structured* IOCs it can validate
(Telegram/Discord/Firebase tokens, full `http(s)` URLs), each tagged `decoded_from="xor:0x5a"`.
Bare domains/emails are never brute-forced into existence. Bounded (candidate + length caps) so a
hostile blob can't cause a decode bomb.

### 4. Native library analysis (`.so`)
Previously ignored beyond ABI. `_analyze_native_libs()` now carves printable ASCII + UTF-16LE
strings from each unique `.so` (dedup across ABIs) and feeds them to **the same calibrated IOC
extractor** (`so:<lib>` provenance) and the evasion tables — a C2 host or emulator probe hidden in
native code is now surfaced.

### 5. Broader IOC extraction
`_scan_binary_assets()` carves strings from **binary** `assets/` and `res/raw/` config blobs
(`.dat`, `.bin`, …) that the v1 utf-8 text pass dropped, recovering C2 endpoints stored in packed
configs. Size-capped; text files remain covered by the existing pass.

### 6. Anti-analysis / evasion detection (new)
`dex_deep.detect_evasion()` + `evasion_signatures.json` detect emulator, root, anti-debug and
anti-instrumentation (Frida/Xposed) probes across DEX + native strings, corroborated by clustered
YARA rules (`evasion.yar`, 2-of-N to avoid single-word noise). Populates
`StaticResult.anti_analysis`. Framed as **ATT&CK T1633-adjacent evasion indicators, not automatic
malice** — banking/DRM/anti-cheat legitimately harden.

### 7. Architecture / maintainability
Signatures live in `app/data/*.json` and `rules/*.yar`. New logic is split into small **pure**
modules (`binutils`, `signatures`, `deobfuscate`, `dex_deep`, `yara_engine`) that import no
androguard and are unit-tested with synthetic inputs — the "import never requires androguard"
invariant holds. The tested v1 functions (`assess_packer`, `detect_dynamic_load_signals`, …) are
unchanged; new signals are additive.

## New / changed files
```
app/data/packer_signatures.json      app/pipeline/binutils.py
app/data/evasion_signatures.json     app/pipeline/signatures.py
app/data/dex_api_signatures.json     app/pipeline/deobfuscate.py
rules/packers.yar                    app/pipeline/dex_deep.py
rules/evasion.yar                    app/pipeline/yara_engine.py
app/schemas.py  (+suspicious_apis, +anti_analysis, +entropy on StaticResult)
app/pipeline/static_engine.py  (wiring; data-driven packer table)
tests/test_static_v2.py  (18 tests)
```

## Honest strength assessment

| | v1 | sa2.0 |
|---|---|---|
| Packer detection | ~18 substrings, no YARA/entropy | 32 sigs + YARA + entropy + identifier-obf |
| DEX depth | ~7 dynamic-load markers | curated capability table over full pool |
| Deobfuscation | Base64 recursion | + hex + single-byte XOR (precision-gated) |
| Native `.so` | ABI only | strings → IOCs + evasion |
| Evasion detection | none | emulator/root/anti-debug/anti-instrumentation |
| Maintainability | hardcoded | data files (JSON + YARA) |

**Rough rating: ~4/10 → ~7/10** on an internal, non-representative basis — a *capability* judgement,
not a validated detection rate (no labelled corpus was run here; the existing `scripts/benchmark.py`
weak-label pre-screen is the place to measure that empirically).

## Honest limitations (roadmap, not claims)
- No smali/instruction-level control-flow analysis or reflective-call resolution.
- No emulated string-decryption (multi-byte/keyed ciphers beyond single-byte XOR are not brute-forced).
- The YARA rule set is a **starter** (packers + evasion clusters), not a maintained malware-family corpus.
- Native analysis is string-level only (no symbol/JNI-export or disassembly).
- Signature/entropy heuristics can be evaded by a determined packer — which is exactly why the
  design routes packed/blind samples to the dynamic engine (`must_run_dynamically`).
- A verified false-positive/recall rate needs the calibration corpus; the numbers above are a
  capability estimate, reported honestly as such.

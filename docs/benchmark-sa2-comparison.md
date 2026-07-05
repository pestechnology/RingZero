# Static Engine — OLD (main) vs NEW (sa2.0) Comparison

> **Run:** 2026-07-04 · N = 300 malware + 300 benign · same cached corpus · 8 workers
> **Method:** both engines run over the *identical* `c2-samples` Docker volume (parsed, never executed,
> `--network none`), via isolated git worktrees `main` (old) and `origin/sa2.0` (new). Per-sample
> subprocess isolation, 90 s/APK timeout — same harness as `scripts/benchmark.py`, but recording the
> full sa2.0 signal set per sample (the shipped pre-screen flag reads none of them).
> **Read the honesty note before quoting any number.** Weak labels (MalwareBazaar family / AndroZoo
> `vt=0`), small non-representative internal set. Triage calibration, **not** a validated detection rate.

---

## TL;DR

On this weak-label triage corpus, **sa2.0 does not improve the static pre-screen, and it introduces two
real regressions.** The recall/FP the product ships on is carried entirely by v1's `dangerous_combos`
signal, which sa2.0 leaves unchanged. sa2.0's *new* value (deep per-sample evidence for a human
examiner) is not what this benchmark measures — but the benchmark does expose that the new extraction
passes are **noisy on benign apps and ~24 % slower**, which needs tightening before the PR lands.

| Metric (parsed samples) | OLD (main) | NEW (sa2.0) | Read |
|---|---|---|---|
| Pre-screen recall (flag \| malware) | 90.3 % [86.5–93.2] | 90.3 % [86.5–93.2] | **identical** — same rule, same v1 signal |
| Pre-screen FP (flag \| benign) | 10.3 % [7.4–14.3] | 7.3 % [4.9–10.9] | **not a real gain** — see below |
| Benign parse-success | 67.3 % [61.8–72.4] | **50.7 % [45.0–56.3]** | **regression** — 50 more benign timeouts |
| Malware parse-success | 91.3 % [87.6–94.0] | 91.3 % [87.6–94.0] | unchanged |
| Median parse time | 14.3 s | **17.7 s (+24 %)** | slower → the extra timeouts |
| Median Δ IOCs, malware | — | **+2** | new passes add ~nothing on malware |
| Median Δ IOCs, benign | — | **+1280** (max +59 823) | noise explosion on benign |

---

## 1. The "lower false-positive rate" is an artifact, not a precision gain

NEW's benign FP looks better (10.3 % → 7.3 %), but it is **entirely** caused by the new engine timing
out on more benign apps — an unparsed app is never flagged, so it silently leaves the FP denominator's
numerator.

- Benign flags lost going old→new: **9**. Of those, lost **because NEW failed to parse: 9/9.**
  Lost while still parsed (a genuine precision change): **0**.
- Benign apps NEW newly fails to parse: **50**, all `TIMEOUT` (the ~24 %-slower passes push large
  benign apps over the 90 s cap).

**Framing "7.3 % FP" as an improvement would be dishonest.** On the samples both engines actually parse,
the flag behaves identically; NEW just measures fewer benign apps because it choked on more of them.

## 2. The new IOC-extraction passes are noise-heavy on benign, near-silent on malware

The native `.so` string carving + binary-asset scanning + deobfuscation add IOCs in exactly the wrong
direction on this set:

- **Malware:** median **+2** IOCs; only 1/274 samples gained ≥1000. The extra passes recover almost
  nothing on the actual trojans here.
- **Benign:** median **+1280** IOCs; **84 of 152** parsed benign apps gained ≥1000; worst case a benign
  app went **496 → 60 319** IOCs. Large games with many native libs/asset blobs get tens of thousands of
  junk "IOCs."

This contradicts the commit's "+3 IOCs from native scanning" claim — true for the single benign app
tested, but at corpus scale the native/asset carving is not precision-gated. **Needs a per-sample yield
cap, dedup, and stricter IOC validation before these fields are examiner-trustworthy.**

## 3. New-signal separation (malware vs benign firing rate)

| Signal | Malware | Benign | Assessment |
|---|---|---|---|
| `suspicious_apis` | 91.3 % [87.6–94.0] | 50.0 % [44.4–55.6] | separates, but **redundant** — tracks the existing `must_run_dynamically` (also 91.3 %/50.3 %) and fires on half of benign |
| `anti_analysis` | 47.0 % [41.4–52.7] | 41.7 % [36.2–47.3] | **marginal** — benign apps trip emulator/root checks nearly as often (anti-fraud); not a malice signal |
| `yara_hits` | 20.3 % [16.2–25.2] | 32.0 % [27.0–37.5] | **inverted** — benign fires *more*; starter rule set matches benign packers/SDKs |
| `packer ≥ 50` | 12.3 % [9.1–16.5] | 12.0 % [8.8–16.2] | no separation (consistent with the v1 finding) |

The "0 false anti_analysis on benign" claim held for one Notes app but **not at scale — 41.7 % of benign
trip it.**

## 4. Adding any new signal to the pre-screen flag makes triage worse

Hypothetically OR-ing each into the shipped flag (`dangerous_combos OR c2_service_ioc`):

| Flag ∪ … | Recall | FP |
|---|---|---|
| + `anti_analysis` | 91.3 % | **42.7 %** |
| + `yara_hits` | 91.0 % | 33.0 % |
| + `suspicious_apis` | 91.3 % | **50.3 %** |
| + all three | 91.3 % | 50.3 % |

Every addition buys **+1 malware sample of recall** (90.3 → 91.3 %) at a **3–5× FP blow-up.** None
belong in the flag — same lesson as v1's dropped `packer`/`public-IP`. Keeping them as per-sample
evidence fields (as sa2.0 does) is the right call; feeding them into triage is not.

---

## What sa2.0 is actually for (and why this benchmark can't score it)

This corpus is a **permission-fingerprint triage test** on old, widespread families (Cerberus/Alien/Hydra
≈ 78 %), where `dangerous_combos` already does all the work. sa2.0's additions —
XOR/hex deobfuscation, native-string IOC recovery, an API-capability list, evasion indicators — are aimed
at **deep per-sample evidence for a human examiner**, not at moving this triage rate. That value is real
in principle but **unmeasured here**, and the benign-noise + slowdown findings say the extraction needs
precision + time-budget work before those fields are dependable.

## Recommended changes before merge

1. **Cap/​dedup native + asset IOC extraction** (per-sample yield ceiling; validate before emitting). The
   +59 823-IOC benign case is a correctness/precision bug, not a feature.
2. **Give the new passes a time budget** so benign parse-success returns toward 67 %+ (the +24 % slowdown
   is what's timing apps out). Or gate the heavy passes behind a size/first-pass check.
3. **Curate or drop the starter YARA set** — inverted on this corpus (benign > malware).
4. **Re-frame `anti_analysis`** as a weak route-to-dynamic hint, and tighten the detector (41.7 % benign
   is over-matching common strings), never as malice.
5. **Keep all new signals out of the pre-screen flag** (they already are — don't change that).

## Reproduce

```bash
# corpus already cached in the c2-samples Docker volume (off-host); no re-download.
bash .bench-worktrees/run_compare.sh                 # old then new -> compare_{old,new}.jsonl
backend/.venv/bin/python .bench-worktrees/analyze_compare.py backend/data/benchmark
```

Artifacts (git-ignored): `backend/data/benchmark/compare_old.jsonl`, `compare_new.jsonl`,
`compare_run.log`.

---

*Companion: [`benchmark-results.md`](benchmark-results.md) (the v1 calibration slice this extends).
Weak labels, non-representative set, static-only — CIs not point estimates, never a bare %.*

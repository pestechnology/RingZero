# Static Pre-Screen Benchmark — Results (calibration slice)

> **Run:** 2026-07-04 · N = 300 + 300 · 8 workers · ~43 min · code `81cd7d2`
> **Artifacts:** `backend/data/benchmark/static_prescreen.json` (aggregate) + `static_prescreen.jsonl` (per-sample; git-ignored).
> **Read the honesty section before quoting any number.** These are internal calibration figures on a small, non-representative, **weakly-labelled** set — **not** a validated tool error rate.

---

## What this measures — and what it does NOT

This benchmarks the **static pre-screen only**: *"does static analysis flag a sample as worth detonating?"* — investigative **triage**, i.e. "route this to the dynamic engine," **not** a Command-and-Control verdict. It is deliberately a lower bar than the product's actual claim:

- The full scorer is **coverage-gated** and returns **`INCONCLUSIVE`** on a static-only run — you must detonate to conclude. So a non-flag here is **never "clean,"** it is *"inconclusive — possibly evasion."*
- The real differentiator (the runtime `SSL_write` C2 recovery) is **not** exercised here. This slice exists to (a) prove the static engine parses real trojans and (b) calibrate which static signals actually separate C2 malware from benign apps.

---

## Corpus & labels (weak by construction)

| Side | N | Source | Label meaning |
|---|---|---|---|
| Malware | 300 | MalwareBazaar C2 **families** (Cerberus, Hydra, Alien, Anubis, FluBot, SharkBot, SOVA, TeaBot, SpyNote, Vultur), bytes pulled from AndroZoo | family attribution = **has C2** (banking trojan / RAT) |
| Benign | 300 | AndroZoo `vt_detection = 0` | 0 VirusTotal engines flagged it |

**These labels are WEAK.** Family attribution and `vt=0` are proxies, not ground truth. The set is small and non-representative (AndroZoo skews the malware toward older widespread families — see [corpus caveats](#caveats--threats-to-validity)).

---

## Headline result

The pre-screen rule was refined from the data (see [refinement](#the-refinement-evidence-driven)). Scoring the **shipped** rule and the **old** rule on the *identical* 600 samples:

| Rule (scored on the same 600) | Recall (flag \| malware) | False-positive rate (flag \| benign) |
|---|---|---|
| **Old composite** (`combos OR packer OR c2 OR ip`) | 91.0% [87.2–93.7] | **35.3%** [30.1–40.9] |
| **Shipped: `dangerous_combos OR c2_service_ioc`** | **90.3% [86.5–93.2]** | **12.0% [8.8–16.2]** |
| Alternative: `dangerous_combos` **alone** | 90.3% [86.5–93.2] | **8.7% [6.0–12.4]** |

*(Wilson 95% CIs. Recall/FP are over all 300 per class — unparsed malware count as misses, unparsed benign as not-flagged; see [parse-robustness](#parse-robustness--the-anti-analysis-finding).)*

**The refinement cut the false-positive rate ~3× (35% → 12%) with recall essentially unchanged (~90%).** On *successfully-parsed* samples the pre-screen recall is **98.9% [96.8–99.6]** (271/274).

---

## Per-signal separation (why the rule looks like it does)

For each static signal, the rate at which malware vs benign fire it (same 600):

| Signal | Malware | Benign | Assessment |
|---|---|---|---|
| **`dangerous_combos`** (SMS+INTERNET+CONTACTS…) | **90.3%** [86.5–93.2] | **8.7%** [6.0–12.4] | ⭐ the one real discriminator |
| `hardcoded_public_ip` | 54.3% [48.7–59.9] | 22.7% [18.3–27.7] | noisy (benign CDN/analytics IPs) |
| `must_run_dynamically` | 91.3% [87.6–94.0] | 71.7% [66.3–76.5] | non-discriminative (both high) |
| `native_libs` | 7.3% [4.9–10.9] | 49.3% [43.7–55.0] | **inverted** (benign games use native) |
| `packer≥50` | 8.3% [5.7–12.0] | 18.7% [14.7–23.5] | **inverted** (benign RASP/DRM/ad-SDK packers) |
| `c2_service_ioc` (telegram/discord/firebase token) | 6.3% [4.1–9.7] | 3.7% [2.1–6.4] | rare; weak separation on this set |

**`dangerous_combos` carries the entire signal** — exactly the fake-loan / OTP-stealer permission fingerprint the platform targets. The dropped signals were either **inverted** (packer, native_libs) or **noisy** (hardcoded_public_ip), which is precisely why the old composite's FP was so high.

---

## The refinement (evidence-driven)

**Old:** `dangerous_combos OR packer≥50 OR c2_service_ioc OR hardcoded_public_ip` — OR-ing a strong signal together with two harmful ones (packer *inverted*, public-IP *noisy*) inflated FP to 35%.

**Shipped:** `dangerous_combos OR c2_service_ioc`. Drop `packer`, `hardcoded_public_ip`, `must_run_dynamically`, `native_libs` **from the flag** (they are still measured and reported — `packer_score` still feeds the scorer's `must_run_dynamically` path, it just must not *flag alone*).

### An honest wrinkle worth flagging
On **this** corpus, `dangerous_combos` **alone** is strictly better than the shipped rule: **same recall (271/300)** at **8.7% FP** vs 12.0%. The `c2_service_ioc` escape hatch added **10 benign false positives and caught zero extra malware** — every C2-token-leaking trojan here *also* trips `dangerous_combos`.

It is kept as deliberate **insurance** (CLAUDE.md's *"evidence-degraded single-class HIGH"*): a stealthier sample that suppresses its permission combos but still leaks a named telegram/discord channel token *should* be flagged for detonation. That robustness costs **+3.3 pp FP** on a corpus that doesn't contain such a sample. **This is a documented decision point, not a settled fact** — revisit it against a more evasive corpus.

---

## Parse-robustness & the anti-analysis finding

| | Parsed | Unparsed | All unparsed were… |
|---|---|---|---|
| Malware | 91.3% [87.6–94.0] (274/300) | 26 | `TIMEOUT` (0 crashes) |
| Benign | 72.0% [66.7–76.8] (216/300) | 84 | `TIMEOUT` (0 crashes) |

Two distinct causes, kept separate:

- **26 malware timeouts = anti-analysis.** These trojans **hang** androguard's DEX parser (they never exit-crash) until the per-sample timeout kills them. A benign app doesn't do this. That "defeats static analysis" property is itself a *route-to-dynamic* signal, and it is the clearest evidence for the platform's thesis: **static alone cannot even open ~9% of these — the dynamic engine is not optional.**
- **84 benign timeouts = a tooling limit, not a detection.** 50–150 MB AndroZoo apps exceed the 90 s parse cap. They are **not** flagged (a non-parsed app is never a false positive), so they do not inflate FP — they only lower benign parse-success.

---

## Caveats & threats to validity

- **Weak labels.** MalwareBazaar family attribution + AndroZoo `vt=0` are proxies. This is triage-quality calibration, **not a validated error rate**, and every figure carries a Wilson CI — never quote a bare percentage.
- **Non-representative corpus.** AndroZoo's malware coverage skews toward older widespread families (Cerberus/Alien/Hydra ≈ 78%); newer families (Coper/Octo/SpyNote) are under-represented. Benign apps skew large (games), inflating benign timeouts.
- **Static-only.** This is not the C2 verdict; it is a pre-screen. The dynamic differentiator is untested here.
- **Timeout sensitivity.** The 90 s cap (down from 120 s for speed) raised benign timeouts (84 vs ~59 at 120 s). It does not affect FP, but a longer cap would raise benign parse-success at ~5 min more wall-clock.
- **`c2_service_ioc` net-negative on this set** (see above) — kept as insurance, flagged for re-evaluation.

---

## Reproducibility

```bash
# 1. curate (host, no malware): MalwareBazaar C2 families ∩ AndroZoo, + AndroZoo benign
cd backend && .venv/bin/python scripts/curate_c2_corpus.py --n-malicious 300 --n-benign 300
# 2 + 3. download + benchmark INSIDE the isolated container (malware never on the host)
docker/run-static-benchmark.sh
```

- **Per-sample isolation:** each APK is analysed in its own throwaway subprocess with a hard timeout, so a trojan that hangs/crashes androguard is contained to that one sample — it never deadlocks the run.
- **Free iteration:** every raw signal is persisted to `static_prescreen.jsonl`, so **any future rule change re-scores offline in seconds** — no re-parsing the 12 GB corpus. (Both rules in the headline table were scored this way, on identical samples.)
- **Reproducible conclusion**, not byte-identical: the stable finding is *`dangerous_combos` is the discriminator; the composite over-flags; anti-analysis defeats static parsing on ~9% of C2 malware* — CIs, not point estimates.

---

*Companion: [`pipeline-overview.md`](pipeline-overview.md) · [`c2-scoring-flow.md`](c2-scoring-flow.md). This slice calibrates the STATIC box only; the scoring decider and the dynamic engine are separate.*

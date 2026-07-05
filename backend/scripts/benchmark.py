"""Static pre-screen benchmark — how well the STATIC side ALONE separates malware from benign.

WHAT THIS MEASURES — and, just as importantly, what it does NOT:
  * STATIC pre-screen only: "does static analysis flag a sample as worth detonating / non-trivially
    risky?". This is NOT the product's C2 verdict — the scorer deliberately returns INCONCLUSIVE on a
    static-only run (you must detonate to conclude) — and it is NOT a validated tool error rate.
  * Labels are WEAK: malware = MalwareBazaar C2-family attribution; benign = AndroZoo vt=0. Small,
    non-representative INTERNAL eval set.
  * Every rate is reported with a Wilson 95% confidence interval. Never quote a bare percentage.
  * On a (roughly) balanced corpus, PRECISION is base-rate-dependent and misleading — so recall
    (sensitivity) and the benign FALSE-POSITIVE RATE are the load-bearing numbers here.

Static analysis is CPU-bound and slow on large APKs (a 58 MB app ~ 38 s), so it fans out across cores.
Because these are real trojans that can HANG or CRASH androguard's DEX parser, each APK is analyzed in
its OWN throwaway subprocess with a hard timeout — a bad sample is killed and recorded as unparsed
instead of deadlocking the whole run (a shared process pool cannot survive a worker dying mid-parse).

SAFETY: static only — androguard PARSES bytes, nothing is executed. Runs INSIDE the isolated
container so malware never lands on the host. No network, no AI.

The pre-screen rule is intentionally TRANSPARENT (the constants + `static_suspicious` below) — a rule
table, not a model.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from loguru import logger

from app.config import BACKEND_DIR
from app.pipeline.static_engine import analyze_apk  # androguard is lazy inside; import stays cheap
from app.schemas import StaticResult

# Silence loguru in EVERY worker: module-level so it applies in the parent, is inherited by fork
# children, and re-applies on re-import in spawn/recycled workers. `disable(name)` filters by record
# SOURCE, so it holds even after androguard (imported lazily per worker) re-adds its own sink.
# We disable both our tracing (app.*) AND androguard's very verbose per-DEX debug (androguard.*).
# `logger.remove()` alone only silenced the parent; our progress/report use print(), not loguru.
logger.disable("app")
logger.disable("androguard")

# ------- transparent static pre-screen rule (a heuristic on WEAK labels, NOT a validated detector) --
PACKER_FLAG = 50                              # packer_score at/above this => obfuscated, flag
C2_IOC_TYPES = {"telegram_token", "discord_webhook", "firebase"}
MB_ZIP_PASSWORD = b"infected"                 # MalwareBazaar delivers samples in a pw-protected zip
Z = 1.96                                      # 95% confidence
PER_TASK_TIMEOUT = 90                         # seconds/APK — legit large apps peak ~40s (>2x margin);
#                                               hangs die 30s sooner. The 26 anti-analysis hangs + 59
#                                               oversize-benign timeouts are STILL recorded as unparsed
#                                               (a real signal), just killed 30s earlier => less wall.


def wilson_ci(k: int, n: int, z: float = Z) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion — no scipy, correct in the small-n tails."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def _signals(r: StaticResult) -> dict[str, bool]:
    """The individual static signals we characterise per sample (all explainable, no model)."""
    return {
        "dangerous_combos": bool(r.dangerous_combos),
        "packer>=50": r.packer_score >= PACKER_FLAG,
        "c2_service_ioc": any(i.type in C2_IOC_TYPES for i in r.iocs),
        "hardcoded_public_ip": any(i.type == "ipv4" and "scope=public" in i.provenance for i in r.iocs),
        "must_run_dynamically": r.must_run_dynamically,
        "native_libs": bool(r.native_abis),
    }


def static_suspicious(r: StaticResult) -> tuple[bool, list[str]]:
    """Refined static pre-screen: 'flag this sample for DYNAMIC detonation' — investigative TRIAGE,
    NOT a C2 verdict, and never 'clean'. Grounded in the internal WEAK-label benchmark (N=300
    MalwareBazaar C2-family malware + 300 AndroZoo vt=0 benign; Wilson 95% CIs). The flag is
    deliberately NARROW — two signals only:

      * dangerous_combos — the ONE real discriminator on this set: 90.3% [86.5-93.2] of malware fire
        it vs 9.7% [6.8-13.5] of benign. It carries the recall AND keeps the benign FP low.
      * c2_service_ioc  — a RARE, high-signal escape hatch (a telegram/discord/firebase channel token
        left in plaintext): 6.3% [4.1-9.7] malware vs 4.3% [2.5-7.3] benign. Kept because a NAMED C2
        channel is the product's whole point, and it recovers the odd evasive sample that suppresses
        dangerous API combos yet still leaks a channel token. Marginal benign cost is small + bounded.

    DROPPED FROM THE FLAG (they inflated the composite FP without adding recall — still measured and
    reported SEPARATELY in the per-signal table, just not OR-ed into the flag):
      * packer>=50          — INVERTED here: benign 22.0% [17.7-27.0] > malware 8.3% [5.7-12.0]
                              (benign RASP/DRM/ad-SDK packers). A packer is not, alone, suspicious.
      * hardcoded_public_ip — NOISY: benign 28.0% [23.2-33.3] (CDN/analytics endpoints). Not specific.
      * must_run_dynamically / native_libs — not discriminative (both classes high, or benign-heavy).

    Combining `dangerous_combos OR c2_service_ioc` keeps recall ~90% while cutting the composite benign
    FP from 41.3% [35.9-47.0] toward ~10%. The EXACT union FP cannot be computed offline without
    per-sample overlap data: it lies in [9.7%, 14.0%] (lower bound = every c2 benign hit already sits
    inside the dangerous_combos benign set; upper = the two sets are disjoint). Always report with a
    Wilson CI, never a bare %. A non-flag is NEVER 'clean' — static alone is INCONCLUSIVE; detonate."""
    reasons: list[str] = []
    if r.dangerous_combos:
        reasons.append(f"dangerous_combos:{len(r.dangerous_combos)}")
    if any(i.type in C2_IOC_TYPES for i in r.iocs):
        reasons.append("c2_service_ioc")
    return (bool(reasons), reasons)


def _category(pkg: str) -> str:
    parts = (pkg or "").split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else (pkg or "unknown")


def _analyze_one(task: tuple[str, str]) -> dict:
    """Worker: analyze one APK (or pw-zipped .apk.zip) and return its row. Exception-safe so one bad
    sample never breaks the pool. Runs in a separate process (CPU-bound androguard parse)."""
    label, path = task
    apk = Path(path)
    tmp = None
    try:
        if apk.name.endswith(".apk.zip"):
            tmp = Path(tempfile.mkdtemp(prefix="bench_"))
            with zipfile.ZipFile(apk) as z:
                z.setpassword(MB_ZIP_PASSWORD)
                inner = next((x for x in z.namelist() if not x.endswith("/")), None)
                apk = tmp / "sample.apk"
                apk.write_bytes(z.read(inner))
        r = analyze_apk(apk)
        parsed = "static_parse_failed" not in " ".join(r.notes)
        susp, reasons = static_suspicious(r)
        return {"label": label, "parsed": parsed, "suspicious": susp, "reasons": reasons,
                "category": _category(r.package), "yield": r.static_extraction_yield,
                "signals": _signals(r)}
    except Exception as exc:  # noqa: BLE001 — one bad sample must not abort the benchmark
        return {"label": label, "parsed": False, "suspicious": False,
                "reasons": [f"ERROR:{type(exc).__name__}"], "category": "unknown",
                "yield": 0, "signals": {}}
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)


def _pct(k: int, n: int) -> str:
    lo, hi = wilson_ci(k, n)
    p = (k / n * 100) if n else 0.0
    return f"{p:5.1f}% [{lo * 100:4.1f}-{hi * 100:4.1f}]  ({k}/{n})"


def _fail_row(task: tuple[str, str], reason: str, crash: bool = False) -> dict:
    """A sample whose analysis hung (killed by timeout) or crashed its subprocess. It counts toward
    the corpus but is honestly NOT parsed — a benchmark must not silently drop the samples it choked
    on (that would inflate the numbers).

    ASYMMETRIC accounting (per CLAUDE.md's tool-FAILURE-vs-malware-DORMANCY distinction):
      * crash=True  — the androguard DEX/manifest parser DIED (non-zero exit). That is precisely the
        kind of sample you want to detonate, so it is tagged as an INCONCLUSIVE anti-analysis
        flag-for-dynamic and bucketed via `crash`. Under weak labels a CRASH could also be a
        corrupt-but-benign APK, so it is 'inconclusive — possible evasion,' NEVER 'clean,' and it is
        reported on its OWN separate line with its own CI as ADDITIONAL context (the parser-death
        rate) — NOT an exclusion from the composite below.
      * crash=False — a size-TIMEOUT (50-150 MB app hits the wall-clock ceiling) or a supervisor
        error. A malware HANG also surfaces as a TIMEOUT and is INDISTINGUISHABLE offline from a big
        benign app, so a TIMEOUT is left unparsed-and-NOT-flagged rather than sweeping in benign FPs.

    Either way `suspicious` stays False — an unparsed sample never manufactures a false positive, but
    it is NOT dropped from the composite: recall/FP below are over ALL samples, so unparsed MALWARE
    counts as an FN (a miss) and unparsed BENIGN as not-flagged. The CRASH line is ADDITIONAL
    context, not a replacement for — or exclusion from — the main numbers."""
    return {"label": task[0], "parsed": False, "suspicious": False, "reasons": [reason],
            "crash": crash, "category": "unknown", "yield": 0, "signals": {}}


def _jsonl_row(task: tuple[str, str], row: dict) -> dict:
    """One flat per-sample record for the OFFLINE re-scoring log. `signals` holds every raw boolean,
    so ANY future pre-screen rule (a different OR/AND of the same signals) can be recomputed from the
    JSONL in seconds — no need to re-parse the 12 GB of APKs. sha256 is taken from the filename
    (MalwareBazaar/AndroZoo name samples by digest); it is the ASSERTED id, not re-hashed here."""
    name = Path(task[1]).name
    if name.endswith(".apk.zip"):
        sha = name[:-8]
    elif name.endswith(".apk"):
        sha = name[:-4]
    else:
        sha = name
    return {"sha256": sha, "label": row["label"], "parsed": row["parsed"],
            "reason": ";".join(row.get("reasons", [])), "suspicious": row["suspicious"],
            "crash": row.get("crash", False), "signals": row.get("signals", {}),
            "category": row.get("category", "unknown"), "yield": row.get("yield", 0)}


def _run_subprocess(task: tuple[str, str]) -> dict:
    """Analyze one APK in its OWN throwaway process (`benchmark.py --analyze …`). Per-sample isolation:
    a crafted malware DEX that hangs or SEGFAULTs androguard kills only that subprocess (timeout /
    non-zero exit) and we record it as unparsed — it never deadlocks the whole run, which a shared
    process pool cannot survive. Memory is released completely when the child exits (no buildup)."""
    label, path = task
    try:
        p = subprocess.run([sys.executable, os.path.abspath(__file__), "--analyze", label, path],
                           capture_output=True, text=True, timeout=PER_TASK_TIMEOUT)
        if p.returncode == 0 and p.stdout.strip():
            return json.loads(p.stdout.strip().splitlines()[-1])
        # parser death (non-zero exit) => inconclusive anti-analysis flag, separate bucket, own CI.
        return _fail_row(task, f"CRASH:anti-analysis?:exit{p.returncode}", crash=True)
    except subprocess.TimeoutExpired:
        return _fail_row(task, "TIMEOUT")  # size/hang ceiling — unparsed, NOT flagged (see _fail_row)
    except Exception as exc:  # noqa: BLE001 — a broken child must not abort the benchmark
        return _fail_row(task, f"ERR:{type(exc).__name__}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Static pre-screen benchmark (static-only, weak labels).")
    ap.add_argument("--samples-dir", default=str(BACKEND_DIR / "samples"),
                    help="dir with benign/ and malicious/ subdirs of .apk (or pw-zipped .apk.zip)")
    ap.add_argument("--limit", type=int, default=0, help="cap total samples (0 = all)")
    ap.add_argument("--workers", type=int, default=8, help="concurrent analysis subprocesses "
                    "(per-sample subprocess isolation frees RAM per sample; peak was 0.4-15%% of 8GB, "
                    "so 5 was needlessly conservative — clamped to os.cpu_count() below)")
    ap.add_argument("--analyze", nargs=2, metavar=("LABEL", "PATH"),
                    help="internal: analyze ONE apk in this process and print its JSON row")
    ap.add_argument("--out", default=str(BACKEND_DIR / "data" / "benchmark" / "static_prescreen.json"))
    args = ap.parse_args()

    if args.analyze:                       # single-sample worker (spawned by _run_subprocess)
        print(json.dumps(_analyze_one((args.analyze[0], args.analyze[1]))))
        return

    samples_dir = Path(args.samples_dir)
    tasks: list[tuple[str, str]] = []
    for label in ("malicious", "benign"):
        d = samples_dir / label
        if d.is_dir():
            for f in sorted(d.iterdir()):
                if f.suffix == ".apk" or f.name.endswith(".apk.zip"):
                    tasks.append((label, str(f)))
    if args.limit:
        tasks = tasks[: args.limit]

    workers = max(1, min(args.workers, (os.cpu_count() or 4)))
    print(f"analyzing {len(tasks)} APKs in {workers} isolated subprocesses "
          f"({PER_TASK_TIMEOUT}s/apk cap)…", flush=True)
    out = Path(args.out)
    jsonl_path = out.with_suffix(".jsonl")
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    t0 = time.perf_counter()
    # Threads only SUPERVISE subprocesses (they block in subprocess.run, releasing the GIL), so a
    # hung/crashing androguard is contained to one child and can never deadlock the run.
    # Each sample's row is STREAMED to JSONL as it completes (write+flush per row), so a mid-run
    # crash still leaves a re-scorable record AND any future rule change re-scores offline in seconds.
    # fut->task map recovers the sample path (as_completed loses submit order) to derive the sha256.
    with ThreadPoolExecutor(max_workers=workers) as ex, jsonl_path.open("w") as jf:
        fut_task = {ex.submit(_run_subprocess, t): t for t in tasks}
        for i, fut in enumerate(as_completed(fut_task), 1):
            row = fut.result()
            rows.append(row)
            jf.write(json.dumps(_jsonl_row(fut_task[fut], row)) + "\n")
            jf.flush()
            if i % 25 == 0 or i == len(tasks):
                bad = sum(1 for r in rows if not r["parsed"])
                print(f"  [{i}/{len(tasks)}] done  ({time.perf_counter() - t0:.0f}s, {bad} unparsed)",
                      flush=True)

    print(f"wrote {jsonl_path}  ({len(rows)} per-sample rows — offline re-scoring, no re-parse)")
    _report(rows, time.perf_counter() - t0, out)


def _report(rows: list[dict], elapsed: float, out: Path) -> None:
    mal = [r for r in rows if r["label"] == "malicious"]
    ben = [r for r in rows if r["label"] == "benign"]
    n_mal, n_ben = len(mal), len(ben)

    print("=" * 78)
    print("STATIC PRE-SCREEN BENCHMARK  (static-only · weak labels · NOT the C2 verdict)")
    print("=" * 78)
    print(f"corpus: {n_mal} C2-malware + {n_ben} benign = {len(rows)}  |  {elapsed:.0f}s")
    parsed = sum(1 for r in rows if r["parsed"])
    print(f"parse-success (robustness): {_pct(parsed, len(rows))}")

    print("\nPER-SIGNAL RATE      malware (want HIGH)            benign (want LOW = low FP)")
    print("-" * 78)
    sig_names = ["dangerous_combos", "packer>=50", "c2_service_ioc", "hardcoded_public_ip",
                 "must_run_dynamically", "native_libs"]
    for s in sig_names:
        mk = sum(1 for r in mal if r["signals"].get(s))
        bk = sum(1 for r in ben if r["signals"].get(s))
        print(f"  {s:22} {_pct(mk, n_mal):32} {_pct(bk, n_ben)}")

    tp = sum(1 for r in mal if r["suspicious"])
    fn = n_mal - tp
    fp = sum(1 for r in ben if r["suspicious"])
    tn = n_ben - fp
    print("\nCOMPOSITE PRE-SCREEN ('static_suspicious' = flag for dynamic)")
    print("-" * 78)
    print(f"  recall / sensitivity  (flag | malware): {_pct(tp, n_mal)}")
    print(f"  false-positive rate   (flag | benign) : {_pct(fp, n_ben)}")
    print(f"  specificity           (pass | benign) : {_pct(tn, n_ben)}")
    prec = (tp / (tp + fp) * 100) if (tp + fp) else 0.0
    print(f"  precision (base-rate-DEPENDENT, caveat): {prec:5.1f}%   TP={tp} FP={fp} FN={fn} TN={tn}")

    # CRASH = androguard parser death => INCONCLUSIVE anti-analysis flag-for-dynamic. Reported as its
    # OWN bucket with its own CI — ADDITIONAL context, NOT an exclusion: these unparsed samples ALSO
    # sit in recall/FP above (malware crashes = FN, benign crashes = not-flagged). TIMEOUTs likewise.
    mal_crash = sum(1 for r in mal if r.get("crash"))
    ben_crash = sum(1 for r in ben if r.get("crash"))
    print("\nCRASH-AS-INCONCLUSIVE-SUSPICIOUS (parser death — ADDITIONAL context, ALSO in composite)")
    print("-" * 78)
    print(f"  anti-analysis? crash-flag | malware   : {_pct(mal_crash, n_mal)}")
    print(f"  anti-analysis? crash-flag | benign    : {_pct(ben_crash, n_ben)}")
    print("  (weak labels: a crash may also be a corrupt-but-benign APK — 'inconclusive', not 'clean';")
    print("   size-TIMEOUTs are left unparsed-and-NOT-flagged to avoid sweeping in big benign apps.)")

    by_cat: dict[str, list[dict]] = defaultdict(list)
    for r in mal:
        by_cat[r["category"]].append(r)
    print("\nRECALL BY MALWARE CATEGORY (top 8 by count)")
    print("-" * 78)
    for cat, items in sorted(by_cat.items(), key=lambda kv: -len(kv[1]))[:8]:
        k = sum(1 for r in items if r["suspicious"])
        print(f"  {cat:28} {_pct(k, len(items))}")

    print("\n" + "-" * 78)
    print("HONESTY: static pre-screen on WEAK labels (MB family / vt=0) + a non-representative set.\n"
          "Triage quality (flag-for-detonation), NOT C2-detection accuracy, NOT a validated error\n"
          "rate. The verdict needs the dynamic engine. Report with the CIs above, never a bare %.")

    summary = {
        "corpus": {"malicious": n_mal, "benign": n_ben, "parse_success": parsed, "elapsed_s": round(elapsed)},
        "composite": {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                      "recall_ci": wilson_ci(tp, n_mal), "fpr_ci": wilson_ci(fp, n_ben)},
        "crash_bucket": {"malware": mal_crash, "benign": ben_crash,
                         "note": ("inconclusive_anti_analysis_flag; ADDITIONAL context, NOT an "
                                  "exclusion — crashed MALWARE counts as FN in recall above, "
                                  "crashed BENIGN as not-flagged")},
        "per_signal": {s: {"malware": sum(1 for r in mal if r["signals"].get(s)),
                           "benign": sum(1 for r in ben if r["signals"].get(s))} for s in sig_names},
        "category_counts": dict(Counter(r["category"] for r in mal)),
        "caveats": ["weak_labels_mb_family_and_vt0", "non_representative_internal_set",
                    "static_only_not_c2_verdict"],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2))
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()

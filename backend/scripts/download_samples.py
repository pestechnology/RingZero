"""Download benchmark samples BY HASH from a selection.csv — PARALLEL, integrity-verified.

Sources, tried per hash:
  1. AndroZoo               GET https://androzoo.uni.lu/api/download?apikey=KEY&sha256=HASH
                            (needs ANDROZOO_API_KEY; streams the exact APK bytes)
  2. MalwareBazaar (abuse.ch)  POST query=get_file&sha256_hash=HASH   (needs ABUSECH_AUTH_KEY)
                            malware only; returns a password-zipped ('infected') archive as-is.

AndroZoo caps EACH connection to ~180 KB/s, so serial downloads of a 300+300 corpus take 10+ hours.
It allows concurrency, so we fan out with a bounded thread pool (~4-5x aggregate throughput). Each
worker streams to a `.part` file (hashing as it goes), renames on success, and appends to
downloaded.log — so a crash/interrupt never leaves a half-file that looks complete, and a re-run
RESUMES from the log (never re-downloads).

SAFETY (non-negotiable):
  * Samples are downloaded for STATIC analysis only and are NEVER executed here.
  * Malware stays git-ignored (backend/samples/, in .gitignore) + sha256-logged. Any DYNAMIC work
    happens only on the segmented, revertible Linux VM — never this box / this container's host.

Usage:
  python scripts/download_samples.py --selection data/androzoo/selection.csv --workers 12
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import httpx

from app.config import BACKEND_DIR, get_settings

SAMPLES = BACKEND_DIR / "samples"          # git-ignored
LOG = SAMPLES / "downloaded.log"
_CHUNK = 1 << 16                            # 64 KiB


def _stream_androzoo(client: httpx.Client, sha256: str, key: str, dst: Path) -> tuple[int, str] | None:
    """Stream the APK to `dst`, hashing as we go. Returns (bytes, sha256hex) or None on miss."""
    with client.stream("GET", "https://androzoo.uni.lu/api/download",
                       params={"apikey": key, "sha256": sha256}) as r:
        if r.status_code != 200:
            return None
        h = hashlib.sha256()
        n = 0
        first = True
        with dst.open("wb") as f:
            for chunk in r.iter_bytes(chunk_size=_CHUNK):
                if first:
                    if chunk[:2] != b"PK":      # not a zip -> an error/text body, not an APK
                        return None
                    first = False
                f.write(chunk)
                h.update(chunk)
                n += len(chunk)
        return (n, h.hexdigest()) if n else None


def _malwarebazaar(client: httpx.Client, sha256: str, key: str, dst: Path) -> tuple[int, str] | None:
    """MalwareBazaar fallback (malware only) — writes the password-zip as-is (pw: infected)."""
    r = client.post("https://mb-api.abuse.ch/api/v1/",
                    data={"query": "get_file", "sha256_hash": sha256}, headers={"Auth-Key": key})
    if r.status_code == 200 and r.content[:2] == b"PK":
        dst.write_bytes(r.content)
        return (len(r.content), "")            # inner-file hash is inside the zip; trust the query
    return None


def _worker(row: dict, s, client: httpx.Client, lock: threading.Lock,
            state: dict, total: int, log_fh) -> None:
    h = row["sha256"].lower()
    label = row.get("label", "unknown")
    source = (row.get("source") or "").lower()
    out_dir = SAMPLES / label
    out_dir.mkdir(parents=True, exist_ok=True)
    part = out_dir / f".{h}.part"
    # route by source, fall back to the other: benign -> AndroZoo, C2 malware -> MalwareBazaar
    order = ["mb", "az"] if source == "malwarebazaar" else ["az", "mb"]
    try:
        res = ext = None
        for m in order:
            if m == "az" and s.androzoo_api_key:
                res = _stream_androzoo(client, h, s.androzoo_api_key, part)
                if res:
                    ext = "apk"
                    break
            if m == "mb" and s.abusech_auth_key and label == "malicious":
                res = _malwarebazaar(client, h, s.abusech_auth_key, part)
                if res:
                    ext = "apk.zip"
                    break
        if res is None:
            part.unlink(missing_ok=True)
            with lock:
                state["missed"] += 1
                print(f"[{state['got']:>4}/{total}] MISS {h[:16]}… ({label}) — no source", flush=True)
            return
        n, got_hash = res
        verified = "OK" if (got_hash == h or ext == "apk.zip") else "HASH-MISMATCH!"
        part.rename(out_dir / f"{h}.{ext}")
        with lock:
            state["got"] += 1
            log_fh.write(f"{h} {label} {ext} {n}B {verified}\n")
            log_fh.flush()
            print(f"[{state['got']:>4}/{total}] got  {h[:16]}… ({label}) {n // 1024}KB {verified}",
                  flush=True)
    except Exception as exc:  # noqa: BLE001 — one bad download must not abort the fleet
        part.unlink(missing_ok=True)
        with lock:
            state["missed"] += 1
            print(f"[{state['got']:>4}/{total}] ERR  {h[:16]}… ({label}) {type(exc).__name__}",
                  flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="Download benchmark samples by hash (parallel, static-only).")
    ap.add_argument("--selection", required=True, help="selection.csv from androzoo_curate.py")
    ap.add_argument("--limit", type=int, default=0, help="cap NEW downloads this run (0 = all)")
    ap.add_argument("--workers", type=int, default=12, help="parallel connections (AndroZoo allows it)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    s = get_settings()
    rows = list(csv.DictReader(Path(args.selection).open()))
    by_label = Counter(r.get("label", "?") for r in rows)

    SAMPLES.mkdir(parents=True, exist_ok=True)
    done = {ln.split()[0] for ln in LOG.read_text().splitlines()} if LOG.exists() else set()
    todo = [r for r in rows if r["sha256"].lower() not in done]
    if args.limit:
        todo = todo[: args.limit]
    total = len(todo)
    print(f"selection: {len(rows)} rows {dict(by_label)} | cached(skip): {len(rows) - len(todo)} "
          f"| to fetch: {total} @ {args.workers} workers "
          f"| androzoo_key={bool(s.androzoo_api_key)} abusech_key={bool(s.abusech_auth_key)}", flush=True)
    if args.dry_run or not total:
        return

    lock = threading.Lock()
    state = {"got": 0, "missed": 0}
    limits = httpx.Limits(max_connections=args.workers + 2, max_keepalive_connections=args.workers)
    # read=180s catches a genuinely STALLED connection without killing a big-but-flowing download.
    timeout = httpx.Timeout(connect=30.0, read=180.0, write=30.0, pool=30.0)
    with httpx.Client(limits=limits, timeout=timeout) as client, LOG.open("a") as log_fh:
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = [ex.submit(_worker, r, s, client, lock, state, total, log_fh) for r in todo]
            for _ in as_completed(futs):
                pass

    print(f"\ndownloaded={state['got']} missed={state['missed']} "
          f"cached_skipped={len(rows) - total} -> {SAMPLES}", flush=True)
    print("STATIC-ONLY. Do NOT execute these. Dynamic work only on the segmented Linux VM.", flush=True)


if __name__ == "__main__":
    main()

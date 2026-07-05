"""Curate a C2-SPECIFIC benchmark corpus (the honest way to test a C2 detector).

The product detects C2. So 'malware' here must be malware that HAS C2 — not the adware / riskware a
high vt_detection count sweeps in. AndroZoo's CSV carries only a vt COUNT (no family/behavior), so it
cannot tell C2 from non-C2. MalwareBazaar (abuse.ch) tags samples by FAMILY, and the Android C2
families are well known — banking trojans / RATs / SMS-stealers that beacon to C2 (Cerberus, Hydra,
SpyNote, Coper, Alien, Anubis, FluBot, TeaBot, ERMAC, SharkBot, Hook, SOVA, Octo, BRATA, ...).

So: malicious side = those families (balanced across families for diversity); benign side = AndroZoo
vt=0. Labels stay WEAK (family attribution + vt=0) and are reported downstream with CIs, never a bare
%. This makes 'recall' a fair measure of C2 detection instead of generic-malware detection.

DOWNLOAD SOURCE: we keep only family hashes that ALSO exist in AndroZoo and pull the BYTES from
AndroZoo — MalwareBazaar rate-limits bulk sample download (`get_file`), AndroZoo does not. The family
LABEL still comes from MalwareBazaar; only the download source is AndroZoo.

SAFETY: metadata only — fetches hashes + family tags + benign catalogue rows. NO APK bytes are
downloaded here; that's scripts/download_samples.py, inside the isolated container.
"""
from __future__ import annotations

import argparse
import csv
from collections import Counter
from pathlib import Path

import httpx

from app.config import BACKEND_DIR, get_settings

# Known Android C2 families (banking trojans / RATs / stealers that use command-and-control).
C2_FAMILIES = ["Cerberus", "Hydra", "SpyNote", "Coper", "Alien", "Anubis", "FluBot", "TeaBot",
               "ERMAC", "SharkBot", "Hook", "SOVA", "Octo", "BRATA", "Vultur", "Medusa", "Anatsa",
               "Xenomorph", "Escobar", "Ginp"]


def _mb_family_apks(key: str, families: list[str]) -> dict[str, list[str]]:
    """{family: [sha256, ...]} for Android (apk) samples tagged with each family on MalwareBazaar."""
    pools: dict[str, list[str]] = {}
    with httpx.Client(timeout=45) as c:
        for fam in families:
            try:
                r = c.post("https://mb-api.abuse.ch/api/v1/",
                           data={"query": "get_siginfo", "signature": fam, "limit": "1000"},
                           headers={"Auth-Key": key})
                data = r.json().get("data") or []
            except Exception:  # noqa: BLE001 — a family lookup failure just yields fewer samples
                data = []
            apks = sorted({d["sha256_hash"].lower() for d in data if d.get("file_type") == "apk"})
            if apks:
                pools[fam] = apks
            print(f"  {fam:11} apk={len(apks)}", flush=True)
    return pools


def _balanced(pools: dict[str, list[str]], n: int) -> list[tuple[str, str]]:
    """Round-robin across families for diversity: small families contribute all they have, large ones
    fill the remainder. Deterministic (sorted) so the corpus is reproducible."""
    order = sorted(pools, key=lambda f: len(pools[f]))   # smallest first
    idx = {f: 0 for f in order}
    out: list[tuple[str, str]] = []
    progressed = True
    while len(out) < n and progressed:
        progressed = False
        for f in order:
            if idx[f] < len(pools[f]):
                out.append((pools[f][idx[f]], f))
                idx[f] += 1
                progressed = True
                if len(out) >= n:
                    break
    return out


def _androzoo_covered(csv_path: str, hashes: list[str]) -> set[str]:
    """Which of `hashes` exist in the AndroZoo catalogue (so the bytes can be pulled from AndroZoo,
    which has no tight per-key download rate limit, instead of MalwareBazaar which does)."""
    import duckdb
    con = duckdb.connect()
    con.execute("CREATE TABLE h(x VARCHAR)")
    con.executemany("INSERT INTO h VALUES (?)", [(x,) for x in hashes])
    src = f"read_csv('{csv_path}', header=true, ignore_errors=true, auto_detect=true)"
    rows = con.sql(f"SELECT DISTINCT lower(az.sha256) FROM {src} az JOIN h ON lower(az.sha256)=h.x").fetchall()
    return {r[0] for r in rows}


def _benign_from_androzoo(csv_path: str, n: int, since: str) -> list[tuple[str, str]]:
    import duckdb
    con = duckdb.connect()
    src = f"read_csv('{csv_path}', header=true, ignore_errors=true, auto_detect=true)"
    con.execute(
        f"""CREATE TABLE ben AS
            SELECT sha256, pkg_name FROM {src}
            WHERE TRY_CAST(vt_detection AS INTEGER)=0 AND dex_date>='{since}' AND sha256 IS NOT NULL"""
    )
    rows = con.sql(f"SELECT sha256, pkg_name FROM ben USING SAMPLE {n} ROWS").fetchall()
    return [(str(h).lower(), pkg or "") for h, pkg in rows]


def main() -> None:
    ap = argparse.ArgumentParser(description="Curate a C2-specific corpus (MB families + AndroZoo benign).")
    ap.add_argument("--csv", default=str(BACKEND_DIR / "latest.csv"), help="AndroZoo latest.csv (benign side)")
    ap.add_argument("--n-malicious", type=int, default=300)
    ap.add_argument("--n-benign", type=int, default=300)
    ap.add_argument("--since", default="2020-01-01", help="benign dex_date lower bound (recency)")
    ap.add_argument("--out", default=str(BACKEND_DIR / "data" / "androzoo" / "selection.csv"))
    args = ap.parse_args()

    s = get_settings()
    if not s.abusech_auth_key:
        raise SystemExit("ABUSECH_AUTH_KEY required in .env (MalwareBazaar family lookup)")

    print("[1/4] MalwareBazaar C2-family Android samples:")
    pools = _mb_family_apks(s.abusech_auth_key, C2_FAMILIES)
    all_hashes = [h for hs in pools.values() for h in hs]

    print(f"[2/4] intersecting {len(all_hashes)} C2 hashes with AndroZoo (MB rate-limits bulk "
          "download; AndroZoo does not) — one CSV scan…")
    covered = _androzoo_covered(args.csv, all_hashes)
    pools = {fam: [h for h in hs if h in covered] for fam, hs in pools.items()}
    pools = {fam: hs for fam, hs in pools.items() if hs}
    print(f"      AndroZoo-covered: {sum(len(v) for v in pools.values())} of {len(all_hashes)} "
          f"| per family: {dict(sorted(((f, len(v)) for f, v in pools.items()), key=lambda x: -x[1]))}")
    mal = _balanced(pools, args.n_malicious)
    print(f"      selected {len(mal)} C2 malware across {len({f for _, f in mal})} families "
          f"(all downloadable from AndroZoo): {dict(Counter(f for _, f in mal))}", flush=True)

    print("[3/4] AndroZoo benign (vt=0):")
    ben = _benign_from_androzoo(args.csv, args.n_benign, args.since)
    print(f"      selected {len(ben)} benign", flush=True)

    print("[4/4] writing selection…")
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["sha256", "label", "source", "tag"])
        for h, fam in mal:
            w.writerow([h, "malicious", "androzoo", fam])   # family label from MB, bytes from AndroZoo
        for h, pkg in ben:
            w.writerow([h, "benign", "androzoo", pkg])
    print(f"      wrote {len(mal) + len(ben)} rows -> {out}")
    print("\nLabels are WEAK (family attribution + vt=0). Download in the container, then report the "
          "static C2 pre-screen with confidence intervals — never a bare percentage.")


if __name__ == "__main__":
    main()

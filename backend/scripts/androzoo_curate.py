"""Curate a stratified benchmark corpus from the AndroZoo catalogue (latest.csv[.gz]).

The catalogue is ~20M+ rows / multi-GB. DO NOT load it with pandas (OOM risk). This uses DuckDB
to query the (optionally gzipped) CSV OUT-OF-CORE and emit a small selection list of sha256 hashes
+ labels — which you download LATER (needs the AndroZoo API key, or use MalwareBazaar/F-Droid).

AndroZoo columns: sha256,sha1,md5,dex_date,apk_size,pkg_name,vercode,vt_detection,vt_scan_date,dex_size,markets

Usage:
  cd backend
  .venv/bin/python scripts/androzoo_curate.py --csv /path/to/latest.csv.gz \\
      --n-malicious 300 --n-benign 300 --min-vt 10 --since 2022-01-01 \\
      --out data/androzoo/selection.csv
"""
from __future__ import annotations

import argparse
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser(description="Curate an AndroZoo benchmark selection (DuckDB, no pandas).")
    ap.add_argument("--csv", required=True, help="path to AndroZoo latest.csv or latest.csv.gz")
    ap.add_argument("--n-malicious", type=int, default=300)
    ap.add_argument("--n-benign", type=int, default=300)
    ap.add_argument("--min-vt", type=int, default=10, help="malicious label: vt_detection >= this")
    ap.add_argument("--since", default="2022-01-01", help="dex_date lower bound (recency; drift)")
    ap.add_argument("--out", default="data/androzoo/selection.csv")
    args = ap.parse_args()

    import duckdb  # local import so the app never depends on it

    src = f"read_csv('{args.csv}', header=true, ignore_errors=true, auto_detect=true)"
    con = duckdb.connect()

    # One streaming scan -> a small projection table (spills to disk if needed). Never a full load.
    print(f"[1/4] scanning {args.csv} (streaming; minutes on a multi-GB file)…")
    con.execute(
        f"""CREATE TABLE cat AS
            SELECT sha256, pkg_name, TRY_CAST(vt_detection AS INTEGER) AS vt,
                   CAST(dex_date AS VARCHAR) AS dex_date
            FROM {src}
            WHERE dex_date >= '{args.since}' AND sha256 IS NOT NULL"""
    )
    total = con.sql("SELECT count(*) FROM cat").fetchone()[0]
    print(f"      {total:,} rows since {args.since}")

    print("[2/4] label distribution (vt-consensus is a WEAK label — never a validated truth):")
    con.sql(
        f"""SELECT CASE WHEN vt >= {args.min_vt} THEN 'malicious'
                        WHEN vt = 0 THEN 'benign' ELSE 'grey' END AS label, count(*) AS n
            FROM cat GROUP BY 1 ORDER BY 2 DESC"""
    ).show()

    print("[3/4] stratified selection (SAMPLE applied AFTER the label filter — see note below):")
    # NOTE: USING SAMPLE binds to the FROM relation, so it must sit on a subquery that has ALREADY
    # filtered by label. Sampling `cat` directly and then filtering silently decimates the rare
    # class (300 sampled from 174k -> ~1 malware survives vt>=10). Wrapping the filter fixes it.
    con.execute(
        f"""CREATE TABLE selection AS
            (SELECT sha256, pkg_name, vt, 'malicious' AS label
               FROM (SELECT * FROM cat WHERE vt >= {args.min_vt}) USING SAMPLE {args.n_malicious} ROWS)
            UNION ALL
            (SELECT sha256, pkg_name, vt, 'benign' AS label
               FROM (SELECT * FROM cat WHERE vt = 0) USING SAMPLE {args.n_benign} ROWS)"""
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    con.execute(f"COPY selection TO '{out}' (HEADER, DELIMITER ',')")
    con.sql("SELECT label, count(*) AS n FROM selection GROUP BY 1 ORDER BY 2 DESC").show()
    n_sel = con.sql("SELECT count(*) FROM selection").fetchone()[0]
    print(f"      wrote {n_sel} rows -> {out}")

    print("[4/4] category breakdown of the selection (pkg-name prefix):")
    con.sql(
        """SELECT label,
                  split_part(pkg_name,'.',1) || '.' || COALESCE(split_part(pkg_name,'.',2),'') AS category,
                  count(*) AS n
           FROM selection GROUP BY 1,2 ORDER BY 3 DESC LIMIT 20"""
    ).show()

    print(
        "\nNext: download these sha256s (AndroZoo API key, or MalwareBazaar/F-Droid), run the static "
        "pipeline, and REPORT the benchmark with a confidence interval — not a bare error rate."
    )


if __name__ == "__main__":
    main()

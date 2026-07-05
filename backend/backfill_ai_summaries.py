"""Backfill StaticResult.ai_summary for existing Case records in cidecode.db.

For every stored CaseResult that has static-analysis data, reconstruct the StaticResult,
compute the pre-screen `flagged` status, call ai_summarizer.generate_summary() (OpenAI), and
write the returned summary back into result["static"]["ai_summary"] so the frontend can display
it on old reports.

Safe by default:
  * Makes a timestamped backup of cidecode.db before any write.
  * Idempotent — skips records that already have an ai_summary (use --force to regenerate).
  * Skips records with no static analysis (behavior-only demo seeds where static is null).
  * Minimal mutation — only the `ai_summary` key is added to the stored JSON; nothing else is
    re-serialised, so no other field is touched.
  * Each record is isolated; one failure never aborts the run.

NOTE: generate_summary() makes one real OpenAI API call per processed record.

Run from the backend/ directory:
    .venv/Scripts/python backfill_ai_summaries.py            # backfill missing summaries
    .venv/Scripts/python backfill_ai_summaries.py --dry-run  # show what would happen, no API calls, no writes
    .venv/Scripts/python backfill_ai_summaries.py --force    # regenerate even where a summary exists
"""
from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
import time
from pathlib import Path

from app.pipeline.ai_summarizer import generate_summary
from app.schemas import StaticResult

DB_PATH = Path(__file__).resolve().parent / "cidecode.db"
TABLE = "case"  # SQLModel table name for the Case model (a SQL reserved word — always quoted)

# The transparent pre-screen "flag": dangerous permission combo OR a named C2 channel token.
# Mirrors scripts/benchmark.py::static_suspicious and frontend/lib/prescreen.ts.
C2_IOC_TYPES = {"telegram_token", "discord_webhook", "firebase"}


def is_flagged(static: StaticResult) -> bool:
    return bool(static.dangerous_combos) or any(i.type in C2_IOC_TYPES for i in static.iocs)


def backup_db(db: Path) -> Path:
    dest = db.with_name(f"{db.name}.bak-{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(db, dest)
    return dest


def main() -> int:
    # Windows consoles default to cp1252 and cannot print the em-dash / ✓ / AI summary text
    # (which contains curly quotes). Force UTF-8 so status output never crashes a write path.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass

    ap = argparse.ArgumentParser(description="Backfill ai_summary for existing case reports.")
    ap.add_argument("--force", action="store_true", help="regenerate even where a summary already exists")
    ap.add_argument("--dry-run", action="store_true", help="report only; no OpenAI calls and no DB writes")
    args = ap.parse_args()

    if not DB_PATH.exists():
        print(f"error: database not found at {DB_PATH}", file=sys.stderr)
        return 1

    if not args.dry_run:
        backup = backup_db(DB_PATH)
        print(f"• backed up database -> {backup.name}")
    else:
        print("• DRY RUN — no OpenAI calls, no database writes")

    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row

    rows = con.execute(f'SELECT id, case_id, package, result FROM "{TABLE}" ORDER BY id').fetchall()
    print(f"• {len(rows)} case record(s) found\n")

    counts = {"updated": 0, "skipped_no_static": 0, "skipped_existing": 0, "failed": 0}

    for row in rows:
        cid, pkg = row["case_id"], row["package"]
        try:
            result = json.loads(row["result"]) if row["result"] else None
            static_dict = (result or {}).get("static")

            if not static_dict:
                print(f"  {cid} ({pkg}): no static analysis — skipped")
                counts["skipped_no_static"] += 1
                continue

            if static_dict.get("ai_summary") and not args.force:
                print(f"  {cid} ({pkg}): already has a summary — skipped (use --force to regenerate)")
                counts["skipped_existing"] += 1
                continue

            static = StaticResult.model_validate(static_dict)
            flagged = is_flagged(static)

            if args.dry_run:
                print(f"  {cid} ({pkg}): WOULD summarise (flagged={flagged})")
                counts["updated"] += 1
                continue

            summary = generate_summary(static, flagged)
            if not summary:
                print(f"  {cid} ({pkg}): generate_summary returned nothing (key/API issue) — not written")
                counts["failed"] += 1
                continue

            # minimal mutation: add ONLY ai_summary to the stored JSON, preserve everything else
            static_dict["ai_summary"] = summary
            result["static"] = static_dict
            con.execute(f'UPDATE "{TABLE}" SET result = ? WHERE id = ?', (json.dumps(result), row["id"]))
            con.commit()
            counts["updated"] += 1
            print(f"  {cid} ({pkg}): ✓ flagged={flagged}\n      {summary}\n")

        except Exception as exc:  # noqa: BLE001 — isolate per-record failures
            counts["failed"] += 1
            print(f"  {cid} ({pkg}): FAILED — {type(exc).__name__}: {exc}", file=sys.stderr)

    con.close()
    print("\n— summary —")
    for k, v in counts.items():
        print(f"  {k:20} {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

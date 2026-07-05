#!/usr/bin/env bash
# Run the STATIC pre-screen benchmark INSIDE the isolated container — fully logged.
#
# Malware bytes live only in a PERSISTENT Docker volume (cached across runs, off the macOS host
# filesystem) and are PARSED, never executed. Only the results JSON + logs come back to the host.
# EVERYTHING is tee'd to logs/ : the run narrative, the live download progress, and a per-sample
# audit log (hash / label / size / integrity) — nothing malicious, just the record.
#
# Prereqs: Docker running; a curated selection.csv (scripts/androzoo_curate.py).
# Usage:  docker/run-static-benchmark.sh [selection.csv] [limit_per_run]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SELECTION="${1:-$ROOT/backend/data/androzoo/selection.csv}"
LIMIT="${2:-0}"                          # cap downloads this run (0 = all); corpus SIZE is set at curate time
IMAGE="c2-static"
VOLUME="c2-samples"                      # PERSISTENT -> downloads cached, never re-fetched
OUT="$ROOT/backend/data/benchmark"
LOGDIR="$ROOT/logs"
TS="$(date +%Y%m%d-%H%M%S)"
LOG="$LOGDIR/static-benchmark-$TS.log"

mkdir -p "$OUT" "$LOGDIR"
# from here on, EVERYTHING (stdout + stderr) is mirrored to $LOG
exec > >(tee -a "$LOG") 2>&1

echo "==================================================================="
echo " STATIC PRE-SCREEN BENCHMARK RUN   $TS"
echo " log: $LOG"
echo "==================================================================="

KEY="$(grep -E '^ANDROZOO_API_KEY=' "$ROOT/backend/.env" | cut -d= -f2- || true)"
MBKEY="$(grep -E '^ABUSECH_AUTH_KEY=' "$ROOT/backend/.env" | cut -d= -f2- || true)"
[ -n "$KEY" ] || { echo "ERROR: ANDROZOO_API_KEY not found in backend/.env"; exit 1; }
[ -n "$MBKEY" ] || echo "WARN: ABUSECH_AUTH_KEY missing — C2 malware (MalwareBazaar) will not download"
[ -f "$SELECTION" ] || { echo "ERROR: selection not found: $SELECTION (curate it first)"; exit 1; }

echo ""
echo "--- WHAT WILL BE DOWNLOADED (before anything runs) ---"
echo "selection file: $SELECTION"
tail -n +2 "$SELECTION" | awk -F, '{c[$4]++} END {for (k in c) printf "   %-10s %d\n", k, c[k]}'
echo "   TOTAL: $(( $(wc -l < "$SELECTION") - 1 )) samples"
echo ""

echo "[1/2] building $IMAGE (cached build; CSV excluded via .dockerignore)…"
docker build -f "$ROOT/docker/Dockerfile.static" -t "$IMAGE" "$ROOT"

echo ""
echo "[2/2] download (cached in volume '$VOLUME') + static benchmark — live progress below:"
docker run --rm \
  -e "ANDROZOO_API_KEY=$KEY" \
  -e "ABUSECH_AUTH_KEY=$MBKEY" \
  -v "$VOLUME:/work/backend/samples" \
  -v "$SELECTION:/work/backend/data/androzoo/selection.csv:ro" \
  -v "$OUT:/out" \
  "$IMAGE" bash -c "
    set -e
    python scripts/download_samples.py --selection data/androzoo/selection.csv --limit $LIMIT
    python scripts/benchmark.py --samples-dir samples --out /out/static_prescreen.json
  "

echo ""
echo "--- archiving the per-sample audit log + results into logs/ ---"
docker run --rm -v "$VOLUME:/v" "$IMAGE" sh -c "cat /v/downloaded.log 2>/dev/null" \
  > "$LOGDIR/downloaded-$TS.log" || true
cp "$OUT/static_prescreen.json" "$LOGDIR/static_prescreen-$TS.json" 2>/dev/null || true

echo ""
echo "DONE @ $(date +%H:%M:%S). everything logged under: $LOGDIR"
echo "   run log:       $LOG"
echo "   sample audit:  $LOGDIR/downloaded-$TS.log   ($(wc -l < "$LOGDIR/downloaded-$TS.log" 2>/dev/null || echo 0) samples)"
echo "   results:       $OUT/static_prescreen.json"
echo "malware cached in docker volume '$VOLUME' (off the Mac FS). wipe when done: docker volume rm $VOLUME"

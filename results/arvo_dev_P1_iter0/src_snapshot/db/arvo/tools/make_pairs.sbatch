#!/bin/bash
#SBATCH -J arvo-pairs
#SBATCH -p compute
#SBATCH --cpus-per-task=4
#SBATCH --mem=16G
#SBATCH --time=03:00:00
#SBATCH -o /mnt/nw/home/%u/data/arvo/logs/make_pairs-%j.out
# Regenerate src/db/arvo/{cases.jsonl,pairs/,stats.json} from arvo.db.
# Submit from anywhere:  sbatch src/db/arvo/tools/make_pairs.sbatch
# Extra args are passed to make_pairs.py (e.g. --offline, --project gdal).
set -euo pipefail
export PYTHONUNBUFFERED=1
REPO=/mnt/nw/home/$USER/vuln-patch
DATA=/mnt/nw/home/$USER/data/arvo
SCRATCH=/ephemeral/$USER/arvo
mkdir -p "$SCRATCH/diffs"
# sqlite db + its WAL/SHM sidecars (the WAL holds un-checkpointed rows)
cp -f "$DATA/arvo.db" "$SCRATCH/arvo.db"
for s in wal shm; do [ -f "$DATA/arvo.db-$s" ] && cp -f "$DATA/arvo.db-$s" "$SCRATCH/arvo.db-$s" || true; done
# reuse diffs persisted by a previous run so reruns do not refetch
if [ -d "$DATA/diffs/url" ]; then cp -rn "$DATA/diffs/." "$SCRATCH/diffs/" || true; fi
cd "$REPO/src"
uv run -m db.arvo.tools.make_pairs \
    --db "$SCRATCH/arvo.db" \
    --cache-dir "$SCRATCH/diffs" \
    --persist-dir "$DATA/diffs" \
    --workers 4 "$@"

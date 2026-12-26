#!/usr/bin/env bash
#SBATCH --job-name=d4j-eval
#SBATCH --partition=compute
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=24:00:00
#SBATCH --output=results/slurm/d4j-eval-%j.out
#
# One arm (and optionally one project shard) of scripts/evaluate_crashing.sh on
# the MATS cluster.
#
#   sbatch --export=ALL,VP_MODE=poc,SIDE=holdout,SHARD="Lang" scripts/d4j_eval.sbatch
#
#   VP_MODE   poc | poc+diff            (what the generator sees)
#   SIDE      dev | holdout
#   SHARD     projects for this job, e.g. "Lang" or "Chart Math" (default: all)
#   START_DELAY  seconds to wait first, so jobs submitted together do not get
#                the same results/eval_<side>_<timestamp> directory
#
# The toolchain (Defects4J v3.0.1, its perl deps, svn, the Python 3.11 env with
# fuzz-introspector) lives outside the repo; env.sh unpacks Defects4J into
# shared memory (counted against --mem) and removes it when the job ends.
set -uo pipefail

: "${VP_MODE:?set VP_MODE=poc or poc+diff}"
: "${SIDE:?set SIDE=dev or holdout}"
SHARD="${SHARD:-Chart Closure Lang Math Time}"
sleep "${START_DELAY:-0}"

cd "$SLURM_SUBMIT_DIR"
source "${D4J_TOOLS_ENV:-/mnt/nw/home/$USER/d4j-tools/env.sh}"

export VULNPATCH_MODE="$VP_MODE"
export LLM_BACKEND="${LLM_BACKEND:-openai}"
export GITSHA="$(git rev-parse HEAD)"
export PROJECTS="$SHARD"

echo "job=$SLURM_JOB_ID mode=$VULNPATCH_MODE side=$SIDE shard=[$SHARD] backend=$LLM_BACKEND sha=$GITSHA model=${OPENAI_MODEL:-default} extra=[${EXTRA_RUN_ARGS:-}]"
java -version 2>&1 | head -1
defects4j info -p Lang >/dev/null 2>&1 || { echo "FATAL: defects4j is not usable"; exit 1; }

scripts/evaluate_crashing.sh -s "$SIDE"

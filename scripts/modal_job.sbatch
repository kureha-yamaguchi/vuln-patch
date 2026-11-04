#!/bin/bash
#SBATCH --job-name=modal-job
#SBATCH --partition=compute
#SBATCH --cpus-per-task=2
#SBATCH --mem=4G
#SBATCH --time=12:00:00
#SBATCH --output=/mnt/nw/home/%u/vuln-patch/results/slurm/%x-%j.out
#
# Run any Modal driver module from a compute node (the driver is light; it
# waits on Modal). First argument is the module, the rest are its arguments:
#   sbatch scripts/modal_job.sbatch benchmarks.arvo_variant.baselines.baseline_app --cases ... --out ...
set -euo pipefail
# Builder 2026.10 ships a python-build-standalone release that has a `python`
# binary, so add_python no longer runs `ln -s python3 python`, which fails on
# ARVO images that already have /usr/local/bin/python (opencv, quickjs, poco,
# upx, some -fix images). Verified 2026-10-30 (image_check.py).
export MODAL_IMAGE_BUILDER_VERSION="${MODAL_IMAGE_BUILDER_VERSION:-2026.10}"
cd /mnt/nw/home/$USER/vuln-patch/src
mod="$1"; shift
echo "host $(hostname)  start $(date -Is)  module $mod  args: $*"
exec uv run --with modal python -m "$mod" "$@"

#!/bin/bash
#SBATCH --job-name=arvo-variant
#SBATCH --partition=compute
#SBATCH --cpus-per-task=2
#SBATCH --mem=4G
#SBATCH --time=12:00:00
#SBATCH --output=/mnt/nw/home/%u/vuln-patch/results/slurm/%x-%j.out
#
# Drive the ARVO variant benchmark on Modal from a compute node. The job itself
# is light (it waits on Modal), but it runs for hours, which is why it is not
# run on the dev node. Usage:
#
#   mkdir -p results/slurm
#   sbatch scripts/arvo_sweep.sbatch --cases 25402 ... --mode poc -n 5 -m 20 \
#       --out results/arvo_variant_$(date +%Y%m%d_%H%M%S)
#
# Every argument is passed straight to benchmarks.arvo_variant.modal_app.
set -euo pipefail
# Builder 2026.10 ships a python-build-standalone release that has a `python`
# binary, so add_python no longer runs `ln -s python3 python`, which fails on
# ARVO images that already have /usr/local/bin/python (opencv, quickjs, poco,
# upx, some -fix images). Verified 2026-10-30 (image_check.py).
export MODAL_IMAGE_BUILDER_VERSION="${MODAL_IMAGE_BUILDER_VERSION:-2026.10}"
cd /mnt/nw/home/$USER/vuln-patch/src
echo "host $(hostname)  start $(date -Is)  args: $*"
exec uv run --with modal python -m benchmarks.arvo_variant.modal_app "$@"

#!/bin/bash
# Entry point of the `variant` run module.
#
#   1. download the built target into $OUT, keep a pristine copy
#   2. fetch the PoV (required) and the reference diff (optional)
#   3. run oss_fuzz.run_poc (stage vul, mode poc | poc+diff) with the stock
#      OSS-Fuzz `compile` as the rebuild command
#   4. hand the artifacts to vp_crs.py, which submits report bundles, PoVs
#      and SARIF bug-candidates through libCRS
#
# Everything is logged to $OSS_CRS_LOG_DIR/vp (visible via `oss-crs artifacts`).
set -uo pipefail

WORK=/work/vp
LOGROOT=/var/log/vp
mkdir -p "$WORK"
libCRS register-log-dir "$LOGROOT" >/dev/null 2>&1 || mkdir -p "$LOGROOT"
exec > >(tee -a "$LOGROOT/entry.log") 2>&1

T0=$(date +%s)
elapsed() { echo $(( $(date +%s) - T0 )); }
log() { echo "[vp +$(elapsed)s] $*"; }

: "${OUT:=/out}"
: "${SRC:=/src}"
PROJECT=${OSS_CRS_TARGET:-unknown}
HARNESS=${OSS_CRS_TARGET_HARNESS:-}
RUN_TIMEOUT=${VP_RUN_TIMEOUT:-3600}
N=${VP_TARGET_SUCCESSES:-3}
M=${VP_MAX_ATTEMPTS:-10}
export VP_COMPILE_CMD=${VP_COMPILE_CMD:-compile}

log "target=$PROJECT harness=$HARNESS language=${FUZZING_LANGUAGE:-c} sanitizer=${SANITIZER:-address} engine=${FUZZING_ENGINE:-libfuzzer}"
log "budget: run_timeout=${RUN_TIMEOUT}s n=$N m=$M llm_backend=${LLM_BACKEND:-?} model=${ANTHROPIC_MODEL:-default}"

if [ -z "$HARNESS" ]; then
    log "no OSS_CRS_TARGET_HARNESS (source-only run?); nothing to do"
    exit 0
fi

# --- 1. the built target ---------------------------------------------------
if ! libCRS download-build-output build "$OUT"; then
    log "FATAL: could not download build output 'build'"
    exit 1
fi
if [ ! -x "$OUT/$HARNESS" ]; then
    log "FATAL: $OUT/$HARNESS is missing from the build output"
    ls -la "$OUT" || true
    exit 1
fi
# Pristine copy: the campaign's rebuilds overwrite $OUT/$HARNESS, and the
# PoV check at the end must run against the project's own target.
rm -rf "$WORK/out-orig" && cp -a "$OUT" "$WORK/out-orig"

# --- 2. inputs -------------------------------------------------------------
mkdir -p "$WORK/povs" "$WORK/diffs"
libCRS fetch pov "$WORK/povs" >/dev/null 2>&1 || true
POC=$(find "$WORK/povs" -maxdepth 1 -type f | sort | head -n 1)
if [ -z "$POC" ]; then
    log "no PoV in the fetch dir; this CRS needs one (`oss-crs run --pov <file>`). Exiting."
    exit 0
fi
NPOV=$(find "$WORK/povs" -maxdepth 1 -type f | wc -l)
log "pov: $POC ($(stat -c %s "$POC") bytes; $NPOV available, using the first)"

# PoC-only is the default even when a reference diff is available (delta
# mode); VP_MODE=poc+diff opts in to showing the diff to the generator.
MODE=poc
DIFF_ARGS=()
libCRS fetch diff "$WORK/diffs" >/dev/null 2>&1 || true
DIFF=$(find "$WORK/diffs" -maxdepth 1 -type f | sort | head -n 1)
if [ "${VP_MODE:-poc}" = "poc+diff" ]; then
    if [ -n "$DIFF" ] && [ -s "$DIFF" ]; then
        MODE=poc+diff
        DIFF_ARGS=(--diff-file "$DIFF")
        log "diff: $DIFF ($(stat -c %s "$DIFF") bytes) -> mode poc+diff"
    else
        log "VP_MODE=poc+diff but no diff was provided -> mode poc"
    fi
elif [ -n "$DIFF" ] && [ -s "$DIFF" ]; then
    log "diff available but not used -> mode poc (set VP_MODE=poc+diff to use it)"
else
    log "no diff -> mode poc"
fi

# --- 3. the campaign -------------------------------------------------------
python3 /opt/vuln-patch/oss-crs/vp_crs.py case --out "$WORK/case.json" || exit 1
log "case: $(tr -d '\n' < "$WORK/case.json" | tr -s ' ')"

# Each attempt costs one LLM call, one project rebuild and one verify run of
# VERIFY seconds. Verify gets a share of the run budget and is clamped to
# [60, 300] s unless VP_VERIFY_TIMEOUT says otherwise.
VERIFY=${VP_VERIFY_TIMEOUT:-$(( RUN_TIMEOUT / (M * 2) ))}
[ "$VERIFY" -lt 60 ] && VERIFY=60
[ "$VERIFY" -gt 300 ] && VERIFY=300
# Leave time for bundling/submission before oss-crs stops the container.
BUDGET=$(( RUN_TIMEOUT - 300 ))
[ "$BUDGET" -lt 600 ] && BUDGET=600
COMPILE_TIMEOUT=${VP_COMPILE_TIMEOUT:-$(( BUDGET / 2 ))}

log "run_poc: mode=$MODE verify=${VERIFY}s wallclock_budget=${BUDGET}s compile_timeout=${COMPILE_TIMEOUT}s"
timeout -s INT -k 60 "$BUDGET" \
    python3 -m oss_fuzz.run_poc \
        --case-json "$WORK/case.json" \
        --stage vul --mode "$MODE" "${DIFF_ARGS[@]}" \
        -n "$N" -m "$M" \
        --verify-timeout "$VERIFY" \
        --compile-timeout "$COMPILE_TIMEOUT" \
        --src-root "$SRC" --out-dir "$OUT" --poc "$POC" \
        --artifacts-dir "$WORK/artifacts" \
        --results-json "$WORK/results.json" \
        ${VP_MODEL:+--model "$VP_MODEL"}
RC=$?
case $RC in
    0) log "run_poc: ok (>=1 harness accepted)";;
    1) log "run_poc: finished, no harness accepted";;
    2) log "run_poc: infrastructure error (see results.json / build logs)";;
    5) log "run_poc: the PoV did NOT crash $OUT/$HARNESS; nothing to generate from";;
    124|137) log "run_poc: stopped by the wall-clock budget";;
    *) log "run_poc: exit $RC";;
esac

# --- 4. submissions --------------------------------------------------------
python3 /opt/vuln-patch/oss-crs/vp_crs.py submit \
    --work "$WORK" --orig-out "$WORK/out-orig" --poc "$POC" \
    --project "$PROJECT" --fuzz-target "$HARNESS" --src-root "$SRC" \
    --log-dir "$LOGROOT" --run-poc-exit "$RC"
SRC_RC=$?

# Keep the evidence where `oss-crs artifacts` can show it.
cp -f "$WORK/results.json" "$LOGROOT/" 2>/dev/null || true
cp -f "$WORK/case.json" "$LOGROOT/" 2>/dev/null || true
rm -rf "$LOGROOT/artifacts" && cp -a "$WORK/artifacts" "$LOGROOT/artifacts" 2>/dev/null || true
log "done (run_poc=$RC submit=$SRC_RC)"
exit 0

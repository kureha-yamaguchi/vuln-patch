#!/usr/bin/env bash
set -euo pipefail

ROOT="$PWD"
TOOL_PATH="$PATH"
MODE="${MODE:-smoke}"
REPS="${REPS:-1}"
OUT="${OUT:-$ROOT/results/paired_${MODE}_$(date +%Y%m%d_%H%M%S)}"

export LLM_BACKEND=azure
export LOCAL_LLM_MODEL=gpt-5.4

export JAVA_HOME="${D4J_JAVA_HOME:-/usr/lib/jvm/java-8-openjdk-amd64}"
export PATH="$ROOT/defects4j/framework/bin:$JAVA_HOME/bin:$PATH"

mkdir -p "$ROOT/.cache/jazzer" "$OUT"
OUT="$(cd "$OUT" && pwd)"

export JAZZER_API_JAR="$ROOT/.cache/jazzer/jazzer-api-0.22.1.jar"
export JAZZER_STANDALONE_JAR="$ROOT/.cache/jazzer/jazzer-0.22.1.jar"

PY="${PYTHON_BIN:-$(command -v python)}"

# Keep the development order and refuse changes to a saved assignment.
PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}" \
    "$PY" -m java.measurements.paired_collect "$OUT" --prepare-dev "$MODE"

collect_leg() {
    local rc=0
    PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}" \
    PATH="${EDGE_JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}/bin:$PATH" \
        "$PY" -m java.measurements.paired_collect "$OUT" --archive --prune-checkouts --leg "$1" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "Collection or checkout cleanup exit $rc for $1. Retry with --archive --prune-checkouts --leg." >&2
    fi
}

TOTAL=$(wc -l < "$OUT/selected.txt")

echo "Selected patches: $TOTAL"
echo "Campaigns: $((TOTAL * REPS * 2))"
echo "Output: $OUT"

if [ ! -e "$OUT/git_revision.txt" ]; then
    git rev-parse HEAD > "$OUT/git_revision.txt.tmp"
    mv "$OUT/git_revision.txt.tmp" "$OUT/git_revision.txt"
fi

# Optional independent JUnit control. Archive its classpath before a campaign timeout.
if [ -n "${REGRESSION_CHECKOUT:-}" ]; then
    PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}" \
    PATH="${EDGE_JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}/bin:$PATH" \
        "$PY" -m java.measurements.paired_collect "$OUT" \
        --regression-checkout "$REGRESSION_CHECKOUT" \
        --junit-jar "${JUNIT_JAR:-$ROOT/defects4j/framework/projects/lib/junit-4.11.jar}" || \
        echo "Inspect the regression control checkpoint and measurement log." >&2
fi

# Download and validate required Jazzer dependencies before model calls.
(
    cd "$ROOT/src"
    "$PY" - <<'PY'
from java.execution.jazzer import JazzerEnvironment

env = JazzerEnvironment()
print(env.ensure())
print(env.ensure_driver())
PY
)

for rep in $(seq 1 "$REPS"); do
    i=0

    while read -r label patch; do
        i=$((i + 1))
        name="$(basename "$patch" .patch)"
        id="$(printf '%03d' "$i")_${name}_${label#-}"

        # Alternate treatment order to reduce ordering effects.
        if (( (i + rep) % 2 == 0 )); then
            arms=(HN HR)
        else
            arms=(HR HN)
        fi

        for arm in "${arms[@]}"; do
            LEG="$OUT/rep_${rep}/$arm/$id"
            mkdir -p "$LEG"

            if [ -s "$LEG/result.jsonl" ] && \
               [ -f "$LEG/exit_code.txt" ]; then
                echo "Already recorded: $LEG"
                collect_leg "rep_${rep}/$arm/$id"
                continue
            fi

            if [ -s "$LEG/result.jsonl" ]; then
                echo "Result exists without a completion marker. Preserve and inspect $LEG." >&2
                exit 1
            fi

            export D4J_CHECKOUT_ROOT="$OUT/checkouts/rep_${rep}/$arm"
            mkdir -p "$D4J_CHECKOUT_ROOT"

            EXTRA=()
            if [ "$arm" = "HN" ]; then
                EXTRA+=(--naive neighbourhood)
            fi

            echo "[$i/$TOTAL] repetition=$rep arm=$arm case=$name"

            set +e
            (
                cd "$ROOT/src"

                PAIRED_SAVE_SEEDS=1 "$PY" -u java/run.py \
                    "$label" \
                    --patch_file "$patch" \
                    --model gpt-5.4 \
                    -n 3 \
                    -m 8 \
                    --fuzz_timeout 20 \
                    --verify_timeout 20 \
                    --verify_relations \
                    --coverage \
                    --diffcov \
                    --results_json "$LEG/result.jsonl" \
                    "${EXTRA[@]}"
            ) > "$LEG/run.log" 2>&1

            RC=$?
            set -e

            echo "$RC" > "$LEG/exit_code.txt.tmp"
            mv "$LEG/exit_code.txt.tmp" "$LEG/exit_code.txt"

            if [ ! -s "$LEG/result.jsonl" ]; then
                echo "Pipeline failed before recording a result."
                echo "Inspect: $LEG/run.log"
                exit 1
            fi
            collect_leg "rep_${rep}/$arm/$id"
        done
    done < "$OUT/selected.txt"
done

export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
PATH="${EDGE_JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}/bin:$TOOL_PATH" \
    "$PY" -m java.measurements.paired_collect "$OUT"
"$PY" -m java.measurements.paired_report "$OUT"
echo "All campaigns attempted. Results: $OUT"

#!/usr/bin/env bash
set -euo pipefail

ROOT="$PWD"
MODE="${MODE:-smoke}"
REPS="${REPS:-1}"
OUT="${OUT:-$ROOT/results/paired_${MODE}_$(date +%Y%m%d_%H%M%S)}"

export LLM_BACKEND=azure
export LOCAL_LLM_MODEL=gpt-5.4

# CSD3 Java 8 Path
export JAVA_HOME=/usr/lib/jvm/java-1.8.0-openjdk
export PATH="$ROOT/defects4j/framework/bin:$JAVA_HOME/bin:$PATH"

mkdir -p "$ROOT/.cache/jazzer" "$OUT"

export JAZZER_API_JAR="$ROOT/.cache/jazzer/jazzer-api-0.22.1.jar"
export JAZZER_STANDALONE_JAR="$ROOT/.cache/jazzer/jazzer-0.22.1.jar"

PY="${PYTHON_BIN:-$(command -v python)}"

# Frozen development queues only.
"$PY" src/java/dataset/build_split_queue.py \
    --side dev --kind semantic \
    --out "$OUT/semantic.txt"

"$PY" src/java/dataset/build_split_queue.py \
    --side dev --kind crashing \
    --out "$OUT/crashing.txt"

cat "$OUT/semantic.txt" "$OUT/crashing.txt" > "$OUT/queue.txt"

if [ "$MODE" = "single" ]; then
    grep -E '/patch1-Lang-50-SimFix[.]patch$' "$OUT/semantic.txt" > "$OUT/selected.txt"
    test "$(wc -l < "$OUT/selected.txt")" -eq 1
elif [ "$MODE" = "smoke" ]; then
    grep -E 'patch[0-9]+-(Lang-50|Math-32)-' \
        "$OUT/queue.txt" > "$OUT/selected.txt"
elif [ "$MODE" = "full" ]; then
    cp "$OUT/queue.txt" "$OUT/selected.txt"
else
    echo "MODE must be single, smoke or full"
    exit 1
fi

TOTAL=$(wc -l < "$OUT/selected.txt")

echo "Selected patches: $TOTAL"
echo "Campaigns: $((TOTAL * REPS * 2))"
echo "Output: $OUT"

git rev-parse HEAD > "$OUT/git_revision.txt"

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
                continue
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

                "$PY" -u java/run.py \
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

            echo "$RC" > "$LEG/exit_code.txt"

            if [ ! -s "$LEG/result.jsonl" ]; then
                echo "Pipeline failed before recording a result."
                echo "Inspect: $LEG/run.log"
                exit 1
            fi
        done
    done < "$OUT/selected.txt"
done

echo "All campaigns attempted. Results: $OUT"

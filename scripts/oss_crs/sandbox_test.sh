#!/bin/bash
# Runs INSIDE the Modal VM sandbox (dockerd already up). Arguments:
#   $1 target        muparser | libxml2
#   $2 run timeout   seconds, for `oss-crs run --timeout` and VP_RUN_TIMEOUT
#   $3 pov path      a crashing input, or "-" (muparser takes it from ARVO)
#   $4 reproduce     1 = rebuild the first report bundle by hand afterwards
set -uo pipefail
TARGET=${1:-muparser}
RUN_TIMEOUT=${2:-3000}
POV_IN=${3:--}
DO_REPRO=${4:-1}
export PATH=/usr/local/bin:/root/.local/bin:$PATH
T0=$(date +%s)
log() { echo "[sandbox +$(( $(date +%s) - T0 ))s] $*"; }
step() { log "===== $* ====="; }

W=/root/work
mkdir -p "$W" && cd "$W"
docker info --format '{{.ServerVersion}} cpus={{.NCPU}} mem={{.MemTotal}}' || exit 1
df -h / | tail -1
nproc; free -g | head -2

step "repo subset"
rm -rf /root/vuln-patch && mkdir -p /root/vuln-patch
tar xzf /root/vuln-patch.tar.gz -C /root/vuln-patch
ls /root/vuln-patch /root/vuln-patch/oss-crs

step "clone ossf/oss-crs and google/oss-fuzz (shallow)"
git clone -q --depth 1 https://github.com/ossf/oss-crs.git
(cd oss-crs && git log -1 --format='oss-crs %h %cd')
if [ "${REGISTRY_MODE:-0}" = 1 ]; then
    # Registry resolution: the compose entry carries no `source`, so oss-crs
    # must look up registry/<name>.yaml (copied here as it would be after the
    # upstream PR merges) and clone the GitHub repo at the pinned tag itself.
    cp /root/vuln-patch/registry/crs-vuln-patch-variant.yaml oss-crs/registry/
    log "registry entry:"; cat oss-crs/registry/crs-vuln-patch-variant.yaml
fi
git clone -q --depth=1 --filter=blob:none --no-checkout https://github.com/google/oss-fuzz.git
(cd oss-fuzz && git sparse-checkout init --cone && git sparse-checkout set projects/muparser projects/libxml2 && git checkout && git log -1 --format='oss-fuzz %h %cd')

mkdir -p targets povs
if [ "$TARGET" = muparser ]; then
    step "ARVO 42487096: vulnerable muparser tree + PoC from n132/arvo:42487096-vul"
    docker pull -q n132/arvo:42487096-vul
    CID=$(docker create n132/arvo:42487096-vul)
    docker cp "$CID:/src/muparser" targets/muparser-src
    docker cp "$CID:/tmp/poc" povs/poc
    cp -r oss-fuzz/projects/muparser targets/muparser-proj
    # The project files of the day (build.sh + harness sources) with today's
    # Dockerfile/base image: the harness file set is what the PoC was found on.
    docker cp "$CID:/src/build.sh" targets/muparser-proj/build.sh && log "using ARVO's build.sh"
    for f in set_eval_fuzzer.cc c_api_fuzzer.cc; do
        docker cp "$CID:/src/$f" "targets/muparser-proj/$f" 2>/dev/null && log "using ARVO's $f"
    done
    docker rm -f "$CID" >/dev/null
    docker rmi n132/arvo:42487096-vul >/dev/null 2>&1 || true
    (cd targets/muparser-src && git log -1 --format='muparser vul tree %H %cd' 2>/dev/null || echo "muparser tree: no .git")
    ls targets/muparser-proj; cat targets/muparser-proj/build.sh | sed -n '/^# build/,$p' | head -30
    FUZZ_PROJ=$W/targets/muparser-proj
    SRC_ARGS=(--target-source-path "$W/targets/muparser-src")
    HARNESS=set_eval_fuzzer
    POV=$W/povs/poc
elif [ "$TARGET" = libxml2 ] && [ -n "${ARVO_CASE:-}" ]; then
    # Same recipe as muparser, for any ARVO libxml2 case whose target is `xml`:
    # vulnerable tree, PoC and that day's project files (build.sh, fuzzer
    # sources, dictionaries, .options) from the -vul image, today's oss-fuzz
    # Dockerfile/base image.
    IMG=n132/arvo:${ARVO_CASE}-vul
    step "ARVO $ARVO_CASE: vulnerable libxml2 tree + PoC from $IMG"
    docker pull -q "$IMG"
    CID=$(docker create "$IMG")
    docker cp "$CID:/src/libxml2" targets/libxml2-src
    docker cp "$CID:/tmp/poc" povs/poc
    cp -r oss-fuzz/projects/libxml2 targets/libxml2-proj
    for f in $(docker run --rm --entrypoint find "$IMG" /src -maxdepth 1 -type f -printf '%f\n'); do
        docker cp "$CID:/src/$f" "targets/libxml2-proj/$f" 2>/dev/null && log "using ARVO's $f"
    done
    docker rm -f "$CID" >/dev/null
    docker rmi "$IMG" >/dev/null 2>&1 || true
    (cd targets/libxml2-src && git log -1 --format='libxml2 vul tree %H %cd' 2>/dev/null || echo "libxml2 tree: no .git")
    ls targets/libxml2-proj; sed -n '1,60p' targets/libxml2-proj/build.sh
    FUZZ_PROJ=$W/targets/libxml2-proj
    SRC_ARGS=(--target-source-path "$W/targets/libxml2-src")
    HARNESS=xml
    POV=$W/povs/poc
else
    FUZZ_PROJ=$W/oss-fuzz/projects/libxml2
    SRC_ARGS=()
    HARNESS=xml
    if [ "$POV_IN" = "-" ]; then log "libxml2 needs --pov (or ARVO_CASE=<id>)"; exit 2; fi
    cp "$POV_IN" povs/pov && POV=$W/povs/pov
fi
log "pov: $(stat -c %s "$POV") bytes, sha256 $(sha256sum "$POV" | cut -c1-16)"

step "compose file"
sed -e "s|/path/to/vuln-patch|/root/vuln-patch|" \
    -e "s|/path/to/crs-vuln-patch-variant|/root/vuln-patch|" \
    -e "s|VP_RUN_TIMEOUT: \"3600\"|VP_RUN_TIMEOUT: \"$RUN_TIMEOUT\"|" \
    /root/vuln-patch/oss-crs/crs-compose.yaml > "$W/crs-compose.yaml"
if [ "${LLM_BACKEND:-anthropic}" = "openai" ]; then
    # Drive the CRS through the OpenAI backend (the compose template defaults
    # to Anthropic). ANTHROPIC_API_KEY stays set: crs.yaml lists it in
    # required_envs and the key is only read when the backend is anthropic.
    sed -i -e "s|LLM_BACKEND: anthropic|LLM_BACKEND: openai|" \
        -e "s|^    # ANTHROPIC_MODEL: .*|    OPENAI_API_KEY: \"\${OPENAI_API_KEY}\"\n    OPENAI_MODEL: \"${OPENAI_MODEL:-gpt-5.5}\"\n    OPENAI_REASONING_EFFORT: \"${OPENAI_REASONING_EFFORT:-high}\"|" \
        "$W/crs-compose.yaml"
fi
if [ "${REGISTRY_MODE:-0}" = 1 ]; then
    sed -i -e '/^  source:$/d' -e '/^    local_path: /d' "$W/crs-compose.yaml"
fi
grep -v '^\s*#' "$W/crs-compose.yaml" | grep -v '^\s*$' | sed -e 's/sk-ant[^"]*/<redacted>/' -e 's/sk-[a-zA-Z0-9_-]*/<redacted>/'

cd "$W/oss-crs"
export OSS_CRS_NONINTERACTIVE=1
COMMON=(--compose-file "$W/crs-compose.yaml" --fuzz-proj-path "$FUZZ_PROJ")

step "oss-crs prepare"
TS=$(date +%s)
uv run oss-crs prepare --compose-file "$W/crs-compose.yaml"; RC=$?
log "prepare rc=$RC in $(( $(date +%s) - TS ))s"; [ $RC -ne 0 ] && exit 10
if [ "${REGISTRY_MODE:-0}" = 1 ]; then
    step "CRS source resolved from the registry"
    for d in $(find / -maxdepth 8 -type d -path '*/crs_src/crs-vuln-patch-variant' 2>/dev/null); do
        log "clone: $d"; git -C "$d" remote get-url origin; git -C "$d" log -1 --format='HEAD %H %cd %s'
        git -C "$d" describe --tags --exact-match 2>/dev/null || git -C "$d" status -sb | head -1
        ls "$d"
    done
fi

step "oss-crs build-target"
TS=$(date +%s)
uv run oss-crs build-target "${COMMON[@]}" "${SRC_ARGS[@]}"; RC=$?
log "build-target rc=$RC in $(( $(date +%s) - TS ))s"; [ $RC -ne 0 ] && exit 11
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep -iE "$(basename "$FUZZ_PROJ")|oss-crs|vuln" | head -20

step "oss-crs run (timeout ${RUN_TIMEOUT}s)"
TS=$(date +%s)
uv run oss-crs run "${COMMON[@]}" "${SRC_ARGS[@]}" --target-harness "$HARNESS" \
    --pov "$POV" --timeout "$RUN_TIMEOUT"; RC=$?
log "run rc=$RC in $(( $(date +%s) - TS ))s"

step "oss-crs artifacts"
uv run oss-crs artifacts "${COMMON[@]}" "${SRC_ARGS[@]}" --target-harness "$HARNESS" --latest; ARC=$?
log "artifacts rc=$ARC"

step "work dir contents"
WD=$(ls -d "$W"/oss-crs/.oss-crs-workdir* 2>/dev/null | head -1)
[ -z "$WD" ] && WD=$(find / -maxdepth 4 -type d -name '.oss-crs-workdir' 2>/dev/null | head -1)
log "workdir: $WD"
find "$WD" -path '*reports*' -name '*.tar.gz' 2>/dev/null | head
find "$WD" -path '*povs*' -type f 2>/dev/null | grep -v '/povs/poc$' | head
find "$WD" -path '*bug-candidates*' -type f 2>/dev/null | head
ENTRYLOG=$(find "$WD" -name entry.log 2>/dev/null | head -1)
if [ -n "$ENTRYLOG" ]; then
    step "module log (entry.log, last 80 lines)"; tail -n 80 "$ENTRYLOG"
fi
SUMMARY=$(find "$WD" -name submission_summary.json 2>/dev/null | head -1)
[ -n "$SUMMARY" ] && { step "submission summary"; cat "$SUMMARY"; }

REPORT=$(find "$WD" -path '*reports*' -name '*.tar.gz' 2>/dev/null | head -1)
REPRO_RC=99
if [ "$DO_REPRO" = 1 ] && [ -n "$REPORT" ]; then
    step "hand reproduction of $(basename "$REPORT")"
    B=$W/bundle && rm -rf "$B" && mkdir -p "$B" && tar xzf "$REPORT" -C "$B"
    ls -R "$B" | head -40; cat "$B/README.txt"; cat "$B/reproduce.sh"
    # oss-crs tags the target image <fuzz-proj dir name>:<repo-hash>
    IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E "^$(basename "$FUZZ_PROJ"):" | head -1)
    log "builder image: $IMG"
    TS=$(date +%s)
    docker run --rm -v "$B:/bundle" "$IMG" bash /bundle/reproduce.sh > "$W/reproduce.log" 2>&1; REPRO_RC=$?
    log "reproduce.sh rc=$REPRO_RC in $(( $(date +%s) - TS ))s"
    grep -nE 'ERROR: AddressSanitizer|SUMMARY:|deadly signal|#0 |#1 |#2 ' "$W/reproduce.log" | head -12
    tail -n 5 "$W/reproduce.log"
fi

step "collect"
cd "$W"
OUTS=()
[ -n "$WD" ] && OUTS+=("$(realpath --relative-to="$W" "$WD")")
[ -f "$W/reproduce.log" ] && OUTS+=(reproduce.log)
[ -f "$W/crs-compose.yaml" ] && OUTS+=(crs-compose.yaml)
tar czf /root/demo_artifacts.tgz --exclude='*/build/*' --exclude='*.o' --exclude='*/out-orig/*' \
    "${OUTS[@]}" 2>/dev/null
ls -la /root/demo_artifacts.tgz
log "RESULT target=$TARGET run_rc=$RC artifacts_rc=$ARC report=${REPORT:-none} reproduce_rc=$REPRO_RC total=$(( $(date +%s) - T0 ))s"
# A libFuzzer replay exits non-zero on a sanitizer crash, so reproduce_rc != 0
# together with an ASan report in reproduce.log is the success case.
[ -n "$REPORT" ] && exit 0
exit 20

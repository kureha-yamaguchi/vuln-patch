# crs-vuln-patch-variant: OSS-CRS wrapper for the PoC-driven variant-harness pipeline

A demo [OSS-CRS](https://github.com/ossf/oss-crs) bug-finding CRS around
`src/oss_fuzz/run_poc.py`. Given a crashing PoV for the target harness, the
run module replays it on the vulnerable build, derives the root-cause region
(crash frames; plus the reference diff when `VP_MODE=poc+diff` and one is supplied), and asks an LLM for new
libFuzzer harnesses that are accepted only if they crash that tree
(`-n 3 -m 10`). Accepted harnesses go out through libCRS.

## The interface gap and how it is bridged

An OSS-CRS **PoV is an input to an existing harness**; this pipeline's output
is a **new harness plus its crashing input**. So:

| What the pipeline produced | Submitted as | How |
|---|---|---|
| accepted harness: source, crashing input, sanitizer report, region files, the PoV, metadata, `reproduce.sh` | `report` bundle (`<harness>.tar.gz`) | `libCRS submit report <dir>` |
| the harness's crashing input, when it also crashes the **project's own** target (pristine build from the build phase) | `pov` | `libCRS submit pov <file>` |
| the crash location of each accepted harness (top project frame + code flow) | `bug-candidate` (SARIF 2.1.0, layout per `libCRS/sarif.py`) | `libCRS submit bug-candidate <file>` (`VP_SUBMIT_BUG_CANDIDATES=0` disables) |

There is no fixed tree inside a CRS run, so the plan's "sibling locations on
the fixed tree" SARIF step reduces to the crash locations above.

## Layout

```
oss-crs/
  crs.yaml                              type bug-finding, required_inputs [pov], c/c++, address, full+delta
  builder.Dockerfile                    FROM ${target_base_image}; `compile`; publishes $OUT as `build`
  bin/compile_target
  docker-compose/variant.Dockerfile     FROM ${target_base_image} + libCRS + pipeline deps + src/{config,llm,variant}.py, src/oss_fuzz/
  docker-compose/entry.sh               fetch PoV/diff -> run_poc.py (stage vul, mode poc|poc+diff) -> vp_crs.py submit
  docker-compose/vp_crs.py              case JSON from the OSS-CRS env; report/pov/bug-candidate submission
  *.dockerignore                        BuildKit per-Dockerfile ignore files (the build context is the repo root)
  crs-compose.yaml                      local compose template (run_env: local, no LiteLLM)
```

The run module is **target-dependent** (built by `oss-crs build-target`
from the target's OSS-Fuzz builder image) because harness rebuilds must use
the project's real build: `ArvoRunner` overwrites the harness source the
build compiles into `$OUT/<harness>` and re-runs the build. The only change
to the pipeline for this is `ArvoRunner(compile_cmd=...)` (default
`arvo compile`, overridable with `VP_COMPILE_CMD`; the module sets
`VP_COMPILE_CMD=compile`, the OSS-Fuzz base-builder script).

Mapping ARVO layout -> OSS-CRS: `/src/<project>` -> `$SRC/<project>` in the
target image; `/out` -> `libCRS download-build-output build $OUT`;
`/tmp/poc` -> first file of `libCRS fetch pov`; `arvo compile` -> `compile`.

Environment knobs (CRS-entry or module `additional_env`):

| Variable | Default | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | required (`required_envs`) | LLM key, read by `src/config.py` |
| `LLM_BACKEND` | `anthropic` | backend selection in `src/config.py` |
| `ANTHROPIC_MODEL`, `ANTHROPIC_EFFORT` | pipeline defaults | model / effort |
| `VP_RUN_TIMEOUT` | `3600` | run budget in seconds; keep equal to `oss-crs run --timeout`. `run_poc` gets `VP_RUN_TIMEOUT-300` s of wall clock, then submission runs |
| `VP_TARGET_SUCCESSES` / `VP_MAX_ATTEMPTS` | `3` / `10` | `-n` / `-m` |
| `VP_VERIFY_TIMEOUT` | `VP_RUN_TIMEOUT/(2m)` clamped to [60,300] | seconds each candidate fuzzes on the vulnerable build |
| `VP_COMPILE_TIMEOUT` | half the budget | per-rebuild timeout |
| `VP_MODEL` | unset | `--model` override |
| `VP_MODE` | `poc` | `poc`: the PoV only, even when a reference diff is supplied. `poc+diff`: also give the generator the diff (delta mode) |
| `VP_SUBMIT_BUG_CANDIDATES` | `1` | emit SARIF bug-candidates |

Logs: `$OSS_CRS_LOG_DIR/vp/` holds `entry.log`, `results.json`,
`submission_summary.json` and the full pipeline `artifacts/` tree (prompts,
every generated harness, build and fuzz logs, crash inputs).

## Local commands

Prerequisites: Docker with buildx + compose v2, `uv`, a checkout of
`ossf/oss-crs`, and `ANTHROPIC_API_KEY` exported (or in a `.env` next to
where you run `oss-crs`; the CLI loads it with dotenv).

```bash
git clone --depth 1 https://github.com/ossf/oss-crs.git && cd oss-crs
git clone --depth=1 --filter=blob:none --no-checkout https://github.com/google/oss-fuzz.git
(cd oss-fuzz && git sparse-checkout init --cone && git sparse-checkout set projects && git checkout)

cp /abs/path/to/vuln-patch/oss-crs/crs-compose.yaml ./vp-compose.yaml
sed -i 's|/path/to/vuln-patch|/abs/path/to/vuln-patch|' vp-compose.yaml
export ANTHROPIC_API_KEY=sk-ant-...

# 1. prepare (nothing to bake; validates the CRS)
uv run oss-crs prepare --compose-file ./vp-compose.yaml

# 2. build the target (ASan/libFuzzer) and the run-module image
uv run oss-crs build-target --compose-file ./vp-compose.yaml \
    --fuzz-proj-path ./oss-fuzz/projects/libxml2

# 3. run with a PoV for the harness (delta mode: add --diff ref.diff)
uv run oss-crs run --compose-file ./vp-compose.yaml \
    --fuzz-proj-path ./oss-fuzz/projects/libxml2 --target-harness xml \
    --pov ./crash-input --timeout 3600

# 4. list what was submitted
uv run oss-crs artifacts --compose-file ./vp-compose.yaml \
    --fuzz-proj-path ./oss-fuzz/projects/libxml2 --target-harness xml --latest
```

`--target-source-path <dir>` on `build-target`/`run`/`artifacts` pins the
project source (e.g. a vulnerable commit); the PoV must crash that build or
the module exits with "the PoV did NOT crash" and submits nothing.

### Rebuilding a report bundle by hand

```bash
tar xzf .oss-crs-workdir/.../reports/vp_harness_N.tar.gz -C bundle
cat bundle/README.txt bundle/metadata.json
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^libxml2:' | head -1)   # <project>:<repo-hash>
docker run --rm -v "$PWD/bundle:/bundle" "$IMG" bash /bundle/reproduce.sh      # copies the harness over $SRC/<file>, `compile`, replays crash/
```

A sanitizer report and a non-zero exit from the replay is the pass condition.

## End-to-end test on Modal (the dev node must not build containers)

`scripts/oss_crs/modal_test.py` runs the whole quickstart flow in a Modal VM
Sandbox with dockerd (`runtime="vm"`), using the muparser ARVO case 42487096
as the target: the vulnerable tree, the PoC and that day's `build.sh` come
from `n132/arvo:42487096-vul`, the OSS-Fuzz project dir from
`google/oss-fuzz/projects/muparser`, and the source is pinned with
`--target-source-path`. The key is read from the repo-root `.env` and passed
as a `modal.Secret`.

```bash
cd src && uv run --with modal python ../scripts/oss_crs/modal_test.py \
    --target muparser --run-timeout 3000 --out-dir ../scripts/oss_crs/runs/<name>
# libxml2 with your own crashing input for `xml`:
cd src && uv run --with modal python ../scripts/oss_crs/modal_test.py --target libxml2 --pov /path/to/crash
```

The driver streams `sandbox.log` and downloads `demo_artifacts.tgz` (the
oss-crs work dir minus build trees, the module logs, `reproduce.log`).

## Test record (2026-10-29/30, Modal VM sandbox, 8 vCPU / 32 GiB, dockerd)

Target: `google/oss-fuzz/projects/muparser` (oss-fuzz e83ae35) with ARVO
42487096's `build.sh` + `set_eval_fuzzer.cc`, source pinned to the vulnerable
tree dd0efc8aee58 (2020-08-19), PoC 280 bytes, harness `set_eval_fuzzer`,
oss-crs 35bbcc6. Log: `scripts/oss_crs/runs/muparser_05/{driver,sandbox}.log`,
artifacts: `scripts/oss_crs/runs/muparser_05/demo_artifacts.tgz`.

| Phase | Result | Time |
|---|---|---|
| `oss-crs prepare` | rc=0 | 113 s |
| `oss-crs build-target --target-source-path ...` | rc=0 (image `muparser-proj:dd0efc8aee58`, builder, run module) | 69 s |
| `oss-crs run --target-harness set_eval_fuzzer --pov poc --timeout 3000` | rc=0; module: PoV reproduced, region 31 fns (code-index), 10 attempts, 2 accepted (`vp_harness_1`, `vp_harness_2`), 134 k tokens on claude-opus-5-5 | 282 s (campaign ~270 s) |
| `oss-crs artifacts --latest` | `reports: 2, bug_candidates: 2, povs: 1` (both PoVs are the same bytes, deduplicated) | 1 s |
| hand rebuild of `vp_harness_2.tar.gz` (`docker run --rm -v bundle:/bundle muparser-proj:dd0efc8aee58 bash /bundle/reproduce.sh`) | `ERROR: AddressSanitizer: heap-buffer-overflow ... muParserBase.cpp:1242:10 in mu::ParserBase::ParseCmdCodeBulk`, rc=1 | 6 s |

Observations: the accepted harnesses reach the crash through
`Eval(double*, int)` (bulk path) rather than the original `ParseString`
route; their crashing input is byte-identical to the PoV (the verify run is
seeded with it), which `metadata.json` records as
`crashing_input_identical_to_pov: true`. Three earlier sandbox iterations fixed
`sb.open` (not in modal 1.6.3; use `sb.filesystem.copy_from_local`), a
`git sparse-checkout -q` flag, the image name used for the hand rebuild
(`<fuzz-proj dir>:<hash>`, not `<project>:`), and `reproduce.sh` not exporting
`FUZZING_LANGUAGE`/`SANITIZER`/`FUZZING_ENGINE`/`ARCHITECTURE` for `compile`.

## Test record, libxml2 (2026-10-30, same sandbox shape)

Target: `google/oss-fuzz/projects/libxml2` (oss-fuzz e83ae35) with ARVO
42521059's project files (`build.sh`, fuzzer sources, dictionaries), source
pinned to the vulnerable tree 0e193f0d61f6 (2022-11-21), PoC 1 591 bytes
(heap-buffer-overflow in `xmlParseTryOrFinish`), harness `xml`, oss-crs
35bbcc6, pipeline at iteration-2 code with the crib fix. Driver:
`modal_test.py --target libxml2 --arvo-case 42521059` (the `ARVO_CASE`
branch of `sandbox_test.sh`). Log and artifacts:
`scripts/oss_crs/runs/libxml2_02/`.

| Phase | Result | Time |
|---|---|---|
| `oss-crs prepare` | rc=0 | 87 s |
| `oss-crs build-target --target-source-path ...` | rc=0 | 62 s |
| `oss-crs run --target-harness xml --pov poc --timeout 3000` | rc=0; PoV reproduced, region 2 fns, 6 attempts, 3 accepted (`vp_harness_1` signature-distinct, `vp_harness_3` and `vp_harness_6` api-distinct), 52 k tokens | 311 s |
| `oss-crs artifacts --latest` | `reports: 3, bug_candidates: 3, povs: 3` | 1 s |
| hand rebuild of `vp_harness_3.tar.gz` (`reproduce.sh` in `libxml2-proj:0e193f0d61f6`) | `ERROR: AddressSanitizer: heap-buffer-overflow ... #0 xmlParseTryOrFinish parser.c:12080`, rc=1 | 15 s |

A first attempt the same morning (`runs/libxml2_01`) completed every phase
but accepted 0/3: the first harness timed out on the PoC (libFuzzer
`-timeout=25`) and attempts 2–10 were rebuilt by a relink-only "crib" line
that kept the first harness's object (bug fixed in `oss_fuzz/arvo.py`
`crib_from_trace`, see the progress log). libxml2's `xml` target reads a
structured fuzz-data format (`xmlFuzzDataInit` / `xmlFuzzReadEntities`);
the accepted harnesses keep that decoding, which is why the PoV still
reproduces through them.

Not exercised: delta mode (`--diff`) and `required_llms` (left out: no
LiteLLM).

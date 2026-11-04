# PoC → variant-analysis harnesses: end-to-end plan (2026-10-29)

Research question: **for a given PoC, can we automatically create fuzzing
harnesses for variant analysis using LLMs?**

System under study: input = a PoC and the pre-patch code base; the PoC's
crash plus fuzz-introspector give the root-cause region; the region plus
the prompt go to the LLM; a harness is accepted only if it crashes the
buggy build; output = N accepted harnesses. Before integrating into
OSS-CRS, benchmark the system against lightweight static variant-analysis
tools on the same inputs.

Decisions fixed with the user on 2026-10-29:

| decision | choice |
|---|---|
| ground truth | ARVO (reproducible OSS-Fuzz vulns, PoC + vul/fix images) |
| language scope | C/C++ only |
| static baselines | Vanir; weggli with LLM-written patterns |
| OSS-CRS depth | demo wrapper, local run on one or two targets |
| LLM | Claude via the Anthropic API (`ANTHROPIC_API_KEY` in repo-root `.env`); default model `claude-opus-5-5`, effort `high`. Backend added to `src/llm.py` 2026-10-29. |
| N / M | 5 accepted harnesses, 20 attempts per case |
| sanitizers | ASan only in the first tier |
| CRS location | `oss-crs/` in this repo until it works |

Companion docs: `src/oss_fuzz/README.md` (the C/C++ front-end this builds
on), `src/java/PROMPT_ANATOMY.md` (the prompt blocks to port),
`src/db/README.md` (how the existing sibling datasets were built; the
ARVO pair set follows the same layout).

---

## 0. What already exists, and what is missing

The C/C++ front-end in `src/oss_fuzz/` already does most of the pipeline:

- `crash_evidence.py` replays a PoC on the vulnerable build and keeps the
  sanitizer report (crash type, frames, allocation stack).
- `analysis.py` + `callgraph.py` diff the fix, take the touched functions
  and the crash-stack frames as seeds, and expand them into a root-cause
  region in both call directions using fuzz-introspector's frontends.
  Which analyser produced the region is recorded (`reachable_source`).
- `prompts.py` (`LibFuzzerPromptBuilder`) builds the prompt: original
  crash, PoC bytes, reference harness, routes in from an existing target,
  patch, touched functions, distinct-finding, metamorphic, required-oracle
  and project-invariant blocks, skeleton.
- `campaign.py` is the generate → build → fuzz loop with the trigger gate
  ("compiles AND crashes the vulnerable build"), signature dedupe, and
  re-steering toward uncovered functions.
- `run.py` runs survivors on HEAD and writes `--results-json` /
  `--artifacts-dir` evidence.

What is missing for this task:

1. **PoC-first input.** Today the bug is chosen from OSV and the fix diff
   is mandatory. The research question makes the PoC the primary input and
   the diff optional. The region must be derivable from the crash alone.
2. **ARVO as the build backend.** Today builds go through OSS-Fuzz
   `helper.py` on a fresh clone. ARVO ships the vulnerable source and a
   working build inside `n132/arvo:<id>-vul`, rebuilt with `arvo compile`.
3. **Prompt parity with the Java path.** The variant-strategy menu with a
   per-harness assigned strategy, the explicit `<root_cause_reachable>`
   coverage map with omitted count, and the consistency-check schema are
   Java-only today.
4. **A benchmark**: dataset, baselines, a shared metric, a runner.
5. **The OSS-CRS wrapper.**
6. **Infrastructure**: Docker on the compute node, the introspector extra.

---

## 1. Infrastructure (week 1, days 1–2)

Facts established 2026-10-29:

- Dev node: Docker 29.5.2 rootless, daemon running. Heavy work is not
  allowed there.
- Compute node `l40-worker` (the only `compute` partition node): Docker
  28.2.2 rootless installed, **daemon not running** for this user
  (`Cannot connect to … /run/user/2109/docker.sock`). 456 GB RAM,
  `/ephemeral` has ~950 GB free. `/ephemeral` is node-local: create dirs
  inside the job, not from dev.
- Repo venv is Python 3.12; `fuzz_introspector` is not installed in it.
  `pyproject.toml` already declares the `introspector` extra; the README
  says its lxml pin needed ≤3.11 when last checked.
- ARVO metadata: `arvo.db` (sqlite, 6138 rows) from ARVO-Meta release
  v3.0.0, copied to `/mnt/nw/home/k.yamaguchi/data/arvo/arvo.db`. Columns:
  `localId, project, reproducer_vul, reproducer_fix, patch_url, fuzz_target,
  fuzz_engine, sanitizer, crash_type, crash_output, report, fix_commit,
  language, repo_addr, submodule_bug`. Composition: c++ 5394 / c 744;
  libfuzzer 4557; asan 4293, msan 1293, ubsan 552; 4482 repos on GitHub.

Tasks:

- [ ] **Start rootless dockerd inside Slurm jobs.** Add a prologue to
  `scripts/arvo_job.sbatch`: `systemctl --user start docker || dockerd-rootless.sh &`,
  wait for the socket, set `DOCKER_HOST`. Verify `docker run --rm
  n132/arvo:25402-vul arvo` reproduces a crash. If rootless Docker cannot
  run ASAN binaries (ptrace / seccomp), fall back to running the ARVO image
  via `apptainer` if present, else ask #support-mats-cluster. This is the
  single biggest schedule risk; do it first.
- [ ] **Image cache.** Pull ARVO images to the compute node's local Docker
  store on `/ephemeral`; each is 2–10 GB. Keep at most the current batch.
- [ ] **Introspector extra.** `uv sync --extra introspector` on 3.12; if the
  lxml pin still blocks it, create a second venv on 3.11 and point
  `run.py` at it only for the index step (the index is already run in a
  subprocess with a timeout).
- [ ] **Baseline tools.** `pip install vanir` (needs Java 11+ and Bazel only
  if built from source), `cargo install weggli`. Both go in a
  `scripts/setup_baselines.sh`.

Acceptance: one Slurm job reproduces an ARVO case, rebuilds it with
`arvo compile`, and runs the fuzz-introspector index over its `/src` tree.

### 1.1 Alternative: run the ARVO builds on Modal instead of Slurm

The user has a Modal token on this machine (`~/.modal.toml`, client 1.6.3).
Modal removes the Docker-daemon problem entirely and parallelises the
benchmark trivially (one container per ARVO case). Two ways to use it:

- **A. ARVO image as a Modal image (preferred).** `modal.Image.from_registry(
  "n132/arvo:<id>-vul", add_python="3.11")` turns each ARVO image into a
  Modal image directly, no Docker-in-Docker. A Modal Function or Sandbox
  then runs `arvo`, drops in the harness, runs `arvo compile`, and fuzzes.
  Default gVisor runtime; ASan binaries are expected to run but this is the
  thing to verify on day one (MSan is the one known to be fragile).
- **B. Docker inside a VM Sandbox.** `modal.Sandbox.create("dockerd",
  runtime="vm", ...)` and then `docker run n132/arvo:<id>-vul arvo` inside,
  exactly as locally. Heavier, but a drop-in for the existing flow if A
  hits a gVisor incompatibility.

Layout: `src/benchmarks/arvo_variant/modal_app.py` with one Function
`run_case(localId, mode)` that (1) materialises the case, (2) runs the
pipeline, (3) writes artifacts to a `modal.Volume`, which is then synced to
`/mnt/nw/home/k.yamaguchi/vuln-patch/results/`. The pipeline code itself
stays unchanged: the ARVO adapter gets a second backend (`local-docker` |
`modal`). LLM calls go out from the Modal container, so the Anthropic key
is a `modal.Secret`.

Costs: CPU-only containers; a case is 1-3 h on 4-8 cores, so the 60-pair
dev+held-out run is roughly a few hundred CPU-hours, spread over as many
containers as the account's concurrency allows.

Decision rule: try the compute-node rootless `dockerd` for one hour on day
one. If it does not come up cleanly, switch to Modal route A and do not look
back; the Slurm path stays only for the introspector index and the static
baselines, which need no Docker.

---

## 2. Pipeline: PoC in, N harnesses out (weeks 1–2)

New entry point `src/oss_fuzz/run_poc.py` (thin; reuses the modules above).
Argument surface:

```
run_poc.py --arvo <localId> | --source DIR --poc FILE --fuzz-target NAME --sanitizer asan
           [--fix-diff FILE]           # optional; absent = PoC-only mode
           [-n 5] [-m 20] [--verify-timeout 120]
           --artifacts-dir DIR --results-json FILE
```

### 2.1 ARVO adapter — `src/oss_fuzz/arvo.py`
- Read the case row from `arvo.db`. Resolve project, fuzz target, sanitizer,
  fix commit, repo address.
- `materialise(localId)`: start the `-vul` container, copy out `/src/<project>`
  (the pre-fix tree), the PoC, and the built target's path. Record the
  source commit from `.git` if present.
- `build(harness_src)`: drop the harness into the project's fuzzer source
  location (reuse the `crib` / `overwrite` decision from `ossfuzz.py`:
  overwrite the existing `fuzz_target` source when the project's build
  compiles it, else crib its compile line), then `arvo compile` inside a
  fresh `-vul` container with the modified tree bind-mounted. Return the
  binary path or compiler output.
- `run(binary, seeds, timeout)`: run under libFuzzer with the PoC as the
  seed corpus; parse the sanitizer report with `crash_evidence.py`.
- `fix_image_run(harness)`: same against `-fix`. A crash here is a
  candidate sibling or an incomplete fix, and is the variant-analysis
  payoff. Record its signature and frames.
- Fetch the fix diff from `repo_addr` + `fix_commit` when `--fix-diff` is
  not given but `--with-diff` is requested (for the PoC+diff arm).

### 2.2 PoC-only root-cause region — `analysis.py`
- Add a seed mode where the touched-function set is empty and the seeds are
  the project frames of the PoC's crash stack (top K project frames, K=5,
  plus the allocation-stack frames for UAF/overflow). Everything downstream
  of that (callgraph expansion, tiers, routes from the existing target)
  is unchanged.
- Record `region_seed = poc_stack | poc_stack+diff` in `as_dict()` so the
  two arms are distinguishable in results.
- Keep the heuristic fallback, but the benchmark must report how many cases
  ran on it (`reachable_source != 'code-index'`).

### 2.3 Prompt parity — `prompts.py`
Audit against `PROMPT_ANATOMY.md`, then port only what is missing:
- `<root_cause_reachable>` coverage map with covered / uncovered split and
  explicit omitted count (`config.MAX_REACHABLE_IN_PROMPT`).
- Variant strategy menu with the campaign **assigning** one strategy per
  attempt (different reachable function / consistency cross-check / flip
  the patched condition; in PoC-only mode the third becomes "flip the
  crashing condition"). Round-robin in `campaign.py`.
- Anchor-then-explore wording around the existing PoC-bytes block: first
  call reproduces the PoC bytes, then fuzz the input *property*.
- Consistency-check schema with placeholders, no worked instance.
- Diff block becomes optional; when absent the crash report is the only
  ground truth and the intro says so.
Record the prompt block list per attempt in `artifacts/prompts/` (already
done) so ablations can be audited later.

### 2.4 Campaign — `campaign.py`
- No functional change to the gate. Add: strategy assignment, and after
  convergence run every accepted harness on the `-fix` image and store
  `fix_crash_signature` per harness.
- Results row per case (append to `--results-json`): localId, project,
  mode (poc / poc+diff), attempts, accepted, distinct signatures, functions
  covered, region size, `reachable_source`, per-harness fix-image outcome,
  tokens and wall-clock.

### 2.5 Pilot
Run 3 libxml2 cases and 2 from another project (e.g. harfbuzz) end to end
on the compute node, N=3, M=10. Acceptance: at least one accepted harness
per case where the PoC reproduces, artifacts complete, no manual steps.

Estimate: 6–8 working days including the adapter debugging.

---

## 3. Benchmark (weeks 2–4)

### 3.1 Dataset: ARVO sibling pairs — `src/db/arvo/`
Build with `src/db/arvo/tools/make_pairs.py` from `arvo.db`:

1. Filter: `language in (c, c++)`, `fuzz_engine = libfuzzer`,
   `sanitizer = asan` (msan images are flagged unreliable under ASLR),
   `fix_commit` present, `submodule_bug = 0`, repo on GitHub (needed by the
   Vanir code extractor and for cheap diff fetching).
2. For each project, fetch the fix diffs of all remaining cases once
   (`git show` on a shallow clone), and extract the touched functions with
   the same enclosing-function logic `analysis.py` already has.
3. Candidate pair (A, B): same project, B's fix later than A's fix, and
   either (a) B's touched functions intersect A's touched functions or A's
   crash-stack project frames, or (b) B's touched file equals A's and the
   crash types match. (a) is "same root cause / incomplete fix", (b) is
   "same bug class nearby".
4. Confirm with the diff-relation classifier already used for the Project
   Zero set (`src/db/project_zero/discover/diff_relate.py`), keeping
   `same_root_cause` and `incomplete_fix` with confidence ≥ 0.8. Write
   `pairs/<A>__<B>/metadata.json` in the existing layout (`fix0`, `fix1`,
   contexts), plus `relationship_kind` and the function-level label:
   `sibling_functions = B's touched functions`.
5. Split: shuffle with a fixed seed; 30 dev, 30 held-out; pilot on 5 dev.
   The held-out set is not opened until the pipeline and prompts are frozen
   (same discipline as `suites/splits/`).

Expected yield: with ~25 projects holding ≥60 cases each, dozens of
candidate pairs; if fewer than 60 confirmed pairs exist, relax (a) to
depth-1 callers/callees of A's touched functions and label the tier.

Every method only ever sees **A's PoC, A's pre-fix tree, and optionally
A's fix diff**. Nothing dated after A's fix is visible. B is label only.

### 3.2 Methods under comparison

| id | method | input | output unit |
|---|---|---|---|
| P1 | ours, PoC-only | PoC + tree | accepted harnesses + crash sites |
| P2 | ours, PoC + diff | PoC + tree + diff | same |
| S0 | static region only (no LLM) | PoC (+diff) + tree | fuzz-introspector region |
| V | Vanir | OSV record for A (fix commit) + tree | flagged `path::function` |
| W | weggli, LLM-written patterns | PoC report + diff + tree | matched functions |

S0 is the cheapest and most important ablation: if B's function is already
in the static region, the LLM's contribution is reaching it with a crash,
not finding it. Report S0 beside P1/P2 always.

Vanir notes: it has code extractors for googlesource and codelinaro hosts;
GitHub needs a small extractor class (or point it at the local clone).
Signatures are generated from A's fix commit; scan A's pre-fix tree with
`offline_directory_scanner --target_selection_strategy all_files`. Parse
`missing_patches[].details[].unpatched_code`.

weggli notes: the same LLM (same model, same budget cap) writes up to 5
weggli patterns from A's crash report and fix diff with one repair turn for
syntax errors; run them over A's tree; map matches to enclosing functions.
Record the patterns as artifacts.

### 3.3 Metrics (per pair, then averaged; function is the unit)
- **sibling hit**: `sibling_functions ∩ flagged_or_reached ≠ ∅`.
  For P1/P2, "reached" has two strengths, reported separately:
  (i) a crash-site or covered function of an accepted harness on A-vul,
  (ii) a crash on the A-**fix** image whose stack contains a sibling
  function (the confirmed-variant result).
- **flagged count**: functions flagged (V, W, S0) or distinct crash
  signatures (P1, P2). Precision proxy.
- **cost**: wall-clock and LLM dollars per pair.
- **pipeline-only**: attempts, accepted, `reachable_source`, region size,
  fraction of accepted harnesses whose crash site lies in the region.
- **self-validation**: for P1/P2 every hit is a crash; for V/W/S0 a hit is
  a location that a human still has to confirm. State this in the table.

Runner: `src/benchmarks/arvo_variant/run.py --pairs dev --methods P1,P2,S0,V,W`
→ `results/arvo_variant_<ts>/{results.jsonl, table.md, artifacts/}`.
Reuse the paper-table code in `src/metrics/core/paper_tables.py` for the
markdown.

### 3.3b Prompt refinement loop (added 2026-10-29 at the user's request)

The crashing-bug and semantic-bug prompts (`bug_class.oracle` sanitizer vs
harness in `oss_fuzz/prompts.py`) are refined for several iterations before
the held-out run, with a three-way split so that tuning never sees the test
set:

| split | size | role |
|---|---|---|
| dev | ~20 pairs | read the failures, change the prompt |
| val | ~20 pairs | decide whether the change helped (no reading of failures) |
| test (held-out) | ~30 pairs | run once, after the freeze |

Each iteration: run P1 on dev + val with the current prompt; read dev
failures only (artifacts/prompts + harnesses + fuzz logs); classify them
(compile error class, built-but-no-trigger, re-found signature, oracle
missing, region miss); change the prompt or a gate; re-run. The decision
metric on val is acceptance rate (accepted / cases with a reproducing PoC)
and sibling-hit rate; a change is kept only if val does not get worse.
Stop when val has not improved for two consecutive iterations, or after
five iterations, whichever is first. Every iteration's prompt is kept as
`results/prompt_iterations/<k>/` with its dev and val tables, so the
refinement history is itself a reportable result. The semantic prompt gets
the same loop on the semantic subset (wrong-value / assertion crash types);
if that subset is too small in ARVO to tune on, say so and report it as
untuned rather than tuning it on test.

### 3.4 Order of work
1. `make_pairs.py` and the pilot 5 pairs (2 days).
2. S0 and P1 on the pilot; fix pipeline issues (2 days).
3. Vanir and weggli adapters on the pilot (3 days; Vanir extractor is the
   unknown).
4. Dev set, all methods, N=5, M=20 (one Slurm array job, ~1 case per
   job; expect 1–3 h per case, dominated by builds) (3 days of compute and
   babysitting).
5. Freeze prompts, run held-out, write `results/.../README.md` (2 days).

---

## 4. OSS-CRS demo wrapper (week 5)

Facts: a CRS is a repo with `oss-crs/crs.yaml`, a builder Dockerfile that
calls `libCRS submit-build-output`, and one Dockerfile per run module. The
framework provides the target source, one harness name, the sanitizer, and
declared inputs (`pov`, `diff`, `seed`, `bug-candidate`, `report`) via
`--pov-dir` / `--diff` and `OSS_CRS_FETCH_DIR`. Modes `full` and `delta`
exist. No registered CRS does PoC-driven variant harness generation.

**Interface gap to decide up front.** An OSS-CRS PoV is an input to an
*existing* harness. Our output is a *new* harness plus its crashing input.
Plan: submit each accepted harness as a `report` bundle (harness source,
crashing input, sanitizer report, region) and, when a generated harness's
crash also reproduces through the project's own target (the campaign
already knows the route in), submit that input as a PoV too. Sibling
locations found on the fixed tree go out as SARIF `bug-candidate`s using
`libCRS/sarif.py` as the reference.

Layout, in a new directory `oss-crs/` at the repo root:
- `crs.yaml`: `type: bug-finding`, `required_inputs: [pov]` (diff
  optional), `supported_target: {language: [c, c++], sanitizer: [address],
  mode: [full, delta]}`, `required_llms`.
- `builder.Dockerfile`: standard OSS-Fuzz build of the target; publish
  `/out` and `/src` as build outputs.
- `docker-compose/variant.Dockerfile` + `entry.sh`: install the repo with
  `uv`, fetch the PoV and diff from the fetch dir, run `run_poc.py --source
  $OSS_CRS_TARGET_SOURCE --poc … --fuzz-target $OSS_CRS_TARGET_HARNESS`,
  rebuild harnesses with the target's own `compile`, register the submit
  dir.
- `crs-compose.yaml` for local runs with `run_env: local`.

Test: libxml2 `xml` harness from the OSS-CRS quickstart, with a PoC taken
from an ARVO libxml2 case, timeout 3600. Then one more project.
Acceptance: `oss-crs run` finishes, `oss-crs artifacts` lists ≥1 report
bundle, and the bundle's harness reproduces when built by hand.

Estimate: 5 working days. Registry submission is out of scope here.

---

## 4b. End result and stopping rule (pre-registered 2026-10-29)

> **Status 2026-10-30 16:45 UTC — reached.** Held-out table, primary
> comparison and demo are in `results/README.md`; the decision log is
> `docs/poc-variant-progress.md`. Only the registry PR remains.


The project is finished when all four artefacts below exist. Nothing else
is added to the scope until they do.

1. **A reproducible pipeline run.** `run_poc.py --arvo <id>` on the 5
   pilot cases yields, for at least 4 of the 5 whose PoC reproduces, ≥1
   accepted harness within M=20 attempts, with no manual step and a
   complete `--artifacts-dir`. Until this holds, nothing downstream starts.
2. **The held-out table.** All five methods (P1, P2, S0 with both seed
   modes, V, W) run on all 30 held-out pairs; every case that could not
   run is listed with its reason. The prompts and the pairing rule are
   frozen before the held-out set is opened, and it is opened once.
3. **An answer to the research question**, in either direction. The
   pre-registered primary comparison is: P1 (PoC-only) sibling-hit rate
   at the confirmed-variant strength (a crash on the A-fix image whose
   stack contains a sibling function) versus S0 and versus the best of
   V/W, on the held-out set, with a paired exact test (McNemar) at n=30
   and the absolute difference reported with its interval. Secondary:
   the weaker hit strength, flagged count, and cost per pair. A null or
   negative result closes the question just as well as a positive one;
   the stopping condition is "the table exists and the comparison is
   computed", not "the pipeline wins".
4. **A working demo CRS.** `oss-crs run` on libxml2 completes within its
   timeout and `oss-crs artifacts` lists ≥1 report bundle whose harness
   reproduces when built by hand from the bundle.

Explicit non-goals until 1–4 are done: Java support, msan/ubsan tiers,
CodeQL/Semgrep baselines, registry submission, and any prompt change
after the held-out set is opened.

## 5. Timeline

| week | milestone |
|---|---|
| 1 | Docker on compute node; ARVO adapter; introspector index on an ARVO tree; 1 case end to end |
| 2 | PoC-only region; prompt parity; pilot 5 cases; `make_pairs.py` |
| 3 | S0 / P1 / P2 on pilot; Vanir and weggli adapters |
| 4 | dev-set run, metrics table, prompt freeze, held-out run |
| 5 | OSS-CRS demo wrapper on libxml2 + one more target |
| 6 | buffer; results README; decide on registry work |

---

## 6. Risks and fallbacks

- **Rootless Docker on the compute node** does not start or cannot run
  sanitizer binaries → apptainer, or request a node with Docker from the
  cluster team. Blocks everything; test on day 1.
- **`arvo compile` does not pick up a new harness** for some projects →
  restrict the benchmark to projects where the overwrite strategy works
  (the existing `--harness-build` logic already names the reason), and
  report the exclusion count.
- **Too few confirmed sibling pairs** → relax the pairing rule by one call
  depth and label the tier; never silently mix tiers.
- **Vanir GitHub extractor** takes longer than a day → run Vanir from the
  local clone with a file-based extractor, or drop to "Vanir signatures
  generated from the local diff" and say so.
- **fuzz-introspector on 3.12** fails → separate 3.11 venv, subprocess call.
- **LLM budget** → cap at M=20 attempts and a per-case token ceiling;
  record spend per case from the first pilot and set the dev-set budget
  from it before launching the array.
- **Cluster rules**: everything in sections 1–4 beyond editing runs under
  `srun`/`sbatch` on `compute`, scratch on `/ephemeral/$USER`, results
  copied back to `/mnt/nw/home/k.yamaguchi`.

---

## 7. Open questions

Resolved 2026-10-29 (see the decisions table at the top): N=5 / M=20,
Claude via the Anthropic API, ASan only, CRS under `oss-crs/` in this repo,
and S0 gets a diff-only arm as well.

Still open:
1. Spend ceiling for the dev-set run [set from the pilot's measured cost
   per case].
2. Slurm + rootless Docker, or Modal, for the ARVO builds [decide on day
   one per §1.1].

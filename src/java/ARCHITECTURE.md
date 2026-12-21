# src/java — package layout

The pipeline runs as `cd src && python java/run.py …`. `run.py` inserts `src/`
onto `sys.path`, so every module is imported absolutely as `java.<subpkg>.<mod>`
and `config` / `llm` (which live in `src/`) resolve too.

## Subpackages (by pipeline station)

| Package | Modules | Role |
|---|---|---|
| `java/` (root) | `run.py`, `verifier_replay.py` | Orchestrator entry point; replay driver. |
| `parsing/` | `java_source` | Java source/AST parsing (javalang). |
| `bug_context/` | `analysis`, `failure_test`, `crash_input`, `call_graph`, `code_context`, `patches` | Extract the bug's context: trigger test, crash input, call graph, source context, patch selection. |
| `relations/` | `relation_synth`, `relation_screen`, `relation_verifier` | Semantic-bug metamorphic/contract relations: synthesise → screen → the soundness+attribution judges. |
| `harness/` | `campaign`, `prompts`, `build`, `repair` | Build & compile Jazzer harnesses; prompt construction; harness repair. |
| `execution/` | `fuzz_runner`, `jazzer`, `oracle_strength` | Run harnesses under Jazzer; classify fired oracles. |
| `dataset/` | `certify_detectability`, `classify_bugs`, `eval_candidates` | Offline dataset tooling: label-verification (detectability certifier), crashing/semantic classification, candidate selection. |
| `studies/` | `j1_judge_audit`, `rulegen_join*` | One-off offline analyses (not in the live path). |

## What the generator sees: `--mode`

`run.py --mode poc` (the default) gives the generator the bug's proof of
concept only: the bug-triggering test and its failure on the buggy build.
`bug_context/poc_seed.py` turns that into the target functions — the
application frames of the test's stack trace (nearest the throw first), or,
when the test fails an assertion, the project methods the test calls (the
failing statement's first) — and `TargetAnalyzer.analyze_poc` expands the
neighbourhood from them. `context.patch_text` is empty, so the harness prompt,
relation synthesis and the repair turns cannot show the diff; `--divcap` and
variant strategy (c) need the diff and are off.

`--mode poc+diff` is the pipeline as it was before the flag: the region is
seeded from the lines the patch changes and the diff is in the prompts.

In both modes the patch still names the bug (its path gives project and bug
id) and is what the accepted harnesses are run against. Each record carries
`mode`, and `poc` records carry `poc_seed`; the two modes are different arms.
`VULNPATCH_MODE` moves the default; `POC_SEED_MAX_FUNCTIONS` (3) caps the seed.

`config.py` and `llm.py` stay in `src/` (shared, imported flat as `config` / `llm`).

See `PROMPT_ANATOMY.md` for a block-by-block breakdown of the crashing-bug
harness prompt built by `harness/prompts.py`.

## Import rule
Intra-package imports are absolute: `from java.execution.fuzz_runner import …`.
Direct-entry scripts (`run`, `verifier_replay`, `dataset/*`) anchor `sys.path`
to the dir containing `config.py`, so they work regardless of depth.

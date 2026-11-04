# Static variant-analysis baselines for the ARVO benchmark

Two lightweight baselines (methods **V** and **W** of
`docs/poc-variant-harness-plan-2026-10-29.md` §3.2) that take the ARVO case's
fix diff and the *vulnerable* tree and return a set of flagged functions as
`path::function` strings (path relative to `/src/<project>`).  They are
compared with the LLM pipeline on the function-level `sibling hit` metric
(§3.3): a V/W hit is a *location a human still has to confirm*, not a crash.

```
baselines/
  common.py        tree walking, enclosing-function lookup (reuses
                   oss_fuzz.analysis.DiffAnalyzer._enclosing_function),
                   changed-line -> function resolution on the real tree,
                   crash-stack parsing, subprocess helper
  vanir.py         baseline V (Google Vanir 1.1.0)
  weggli.py        baseline W (weggli 0.2.4 + LLM-written patterns)
  run_baseline.py  in-container CLI, one baseline x one case -> JSON
  baseline_app.py  Modal driver: one Sandbox per case, results dir + results.jsonl
```

## Running

```sh
cd src
# both baselines on two cases
uv run --with modal python -m benchmarks.arvo_variant.baselines.baseline_app \
    --cases 42487096 42535583 --baseline vanir weggli --out ../results/baselines_<ts>
# one case end to end (42487096, muparser)
uv run --with modal python -m benchmarks.arvo_variant.baselines.baseline_app \
    --self-test --out ../results/baselines_selftest
```

Flags: `--baseline vanir|weggli|all`, `--tree-transfer auto|mount|tar`,
`--vanir-route auto|github|local`, `--cpu/--memory/--sandbox-timeout`,
`--parallel`, `--db` (default `~/data/arvo/arvo.db`), `--diffs` (default
`~/data/arvo/diffs/<localId>.diff`).  Run it from the dev node for short lists
(it only waits on the network); longer lists go through `sbatch`.

In-container entry point (what the driver executes):

```sh
python3 -m benchmarks.arvo_variant.baselines.run_baseline \
    --baseline vanir --case-json /vp_in/case.json --diff-file /vp_in/fix.diff \
    --tree /arvo/src/<project> --out-json /vp_out/vanir.json \
    [--artifacts-dir DIR] [--workdir DIR] [--log FILE] [--vanir-route auto|github|local]
```

`case.json` is the `arvo` table row as `modal_app.load_case` returns it
(`local_id, project, fuzz_target, sanitizer, language, crash_type,
crash_output, fix_commit, repo_addr, patch_url, ...`).

### Where things run (and why it is not the ARVO image)

`modal_app.py` runs the pipeline *inside* `n132/arvo:<id>-vul`.  The baselines
cannot: Vanir's PyPI wheels ship pybind parser extensions linked against
glibc 2.38 and GCC-14's libstdc++ (`objdump -T parser_core.so`), and the
OSS-Fuzz-era ARVO images are Ubuntu 16.04/20.04.  So the driver starts one
Sandbox per case on a **tool image** (`ubuntu:24.04` + python 3.12 +
`vanir==1.1.0` + `weggli 0.2.4` built with cargo + git + `default-jre-headless`
+ the LLM SDKs, `src/` mounted at `/vp/src`) and **mounts the ARVO image
read-only at `/arvo`** with `Sandbox.mount_image`, so the baseline reads the
vulnerable tree at `/arvo/src/<project>` byte-for-byte.  If the mount fails,
`--tree-transfer auto` exports `/src/<project>` from a short-lived ARVO Sandbox
as a tarball and unpacks it into the tool Sandbox (`--tree-transfer tar`
forces that).  The engine directories (`/src/libfuzzer`, `/src/afl`, ...) are
outside `/src/<project>` and never scanned.

## Outputs

`--out/<local_id>/<baseline>.json`:

```json
{"local_id": 42487096, "project": "muparser", "baseline": "vanir",
 "flagged": ["src/muParserBase.cpp::ParserBase::CreateRPN"],
 "raw": {...}, "seconds": 61.3, "error": null}
```

plus `<baseline>.log`, `<baseline>_work/` (Vanir: the OSV record, the
signature file, the detector's JSON/HTML report, the local fix repo; weggli:
scratch) and `<baseline>_artifacts/` (weggli: `pattern_<k>.txt` = pattern,
mode and weggli's raw output).  One line per (case, baseline) is appended to
`--out/results.jsonl` with `flagged`, `n_flagged`, `seconds`, `error`, and for
Vanir `route`, `n_signatures`, `file_level`; for weggli `n_patterns`,
`llm_calls`.

## Baseline V: Vanir (`vanir.py`)

**Given:** `repo_addr` + `fix_commit` (GitHub) or, as fallback, the fix diff;
the vulnerable tree.

**Does:** writes a one-entry OSV file in the GIT ecosystem (affected entry
without `package`, `ranges=[{type: GIT, repo, events: [{introduced: "0"},
{fixed: <sha>}]}]`) and runs

1. `python3 -m vanir.sign_generator_runner --vulnerability_file_name osv.json
   --signature_file_name sigs.json` — Vanir 1.1.0's
   `code_extractors/code_extractor_git.py` handles this ecosystem with
   `git fetch --filter=blob:none --depth=2 <repo> <sha>`, which works for
   GitHub unmodified, so **no extractor subclass was needed** (the plan's
   "googlesource/codelinaro only" note describes the Android extractor).  Vanir
   emits a function signature (hash of the normalised *pre-fix* body) per touched
   function and a line signature per touched file, then drops signatures that
   would also match the patched file.
2. `python3 -m vanir.detector_runner --vulnerability_file_name sigs.json
   --target_selection_strategy=all_files --minimum_number_of_files=1
   offline_directory_scanner <tree>` and parses
   `missing_patches[].details[].unpatched_code`.

**Fallback route `local`** (used automatically when the GitHub route yields no
signatures: merge commit, moved repo, no network): the files the diff touches
are copied out of the vulnerable tree into a throw-away git repo, committed,
the diff is applied with `patch -p1 -f`, committed again, and the resulting
`file://` commit is fed to the same extractor.  `raw.route` says which route
produced the signatures.

**Returns:** `flagged` = `unpatched_code` entries of the form `path::function`
(function-signature hits); `raw.file_level` = file-only entries (line-signature
hits, no function attached); `raw.details` = every detail record;
`raw.signatures_<route>` = the signatures generated; `raw.runs` = the
subprocess transcripts.

**Known limitations**

* Vanir looks for *code identical (after normalisation) to the pre-fix
  function*; in the vulnerable tree the touched functions themselves are
  therefore always flagged.  Anything beyond them is a clone.  Expect many
  cases with `flagged == touched functions` and few real variants; that is the
  baseline's honest behaviour, not a bug.
* Vanir's `ShortFunctionFilter` drops matches for very short functions.
* The test-file filter only applies to the Android ecosystem, so touched test
  files (e.g. `muParserTest.cpp`) get signatures too.
* ARVO's `fix_commit` is sometimes wrong (e.g. 42535583's "fix" bumps a
  pre-commit version); then no C/C++ file is touched and no signature exists.
* The JRE is installed because Vanir's docs list it as a prerequisite, but the
  pip wheels ship pre-generated ANTLR parsers; nothing in this path calls Java.

## Baseline W: weggli (`weggli.py`)

**Given:** `crash_output` (sanitizer report, trimmed to the ASan block without
shadow bytes), the fix diff, the bodies of the functions the fix touched taken
from the *vulnerable* tree (hunk-local extraction from
`db.arvo.tools.touched.extract_touched`, unioned with the same changed lines
resolved on the tree by `common.touched_from_tree`, which catches hunks whose
function header is outside the diff context), and the bodies of the top three
crash-stack frames when they are not already among those (so a wrong
`fix_commit` still leaves the LLM something to pattern).

**Does:** one LLM call (`llm.HarnessGenerator().generate`, same backend as the
pipeline, keys from the repo `.env` through `modal_app.llm_secret()`) asking for
up to 5 weggli patterns as JSON `[{pattern, mode: c|cpp, why}]`; each pattern is
validated by running `weggli [-X] -- <pattern> <probe dir>` (a dir with one trivial `.c` and `.cc` file; weggli exits non-zero on an empty dir) (weggli parses the
query first and exits non-zero on a bad one); one repair call for the rejected
patterns; every surviving pattern runs as `weggli [-X] -- <pattern> <tree>`;
match headers `<path>:<line>` (weggli prints the first line of the enclosing
definition, i.e. the bare return-type line in GNU style) are mapped to
their function with `common.header_at_or_below` (a header on that line or
the next three, else `DiffAnalyzer._enclosing_function` upward).

**Returns:** `flagged` = `path::function` over all matches; `raw.patterns`,
`raw.rejected`, `raw.matches[k]` (`file`, `line`, `function` per match),
`raw.llm_answer_1/2`, `raw.llm_calls` (1 or 2), `raw.context` (touched
functions, crash frames, which bodies were found); artifacts
`pattern_<k>.txt` with weggli's raw output.

**Known limitations**

* Pattern quality is the LLM's; very generic patterns flag hundreds of
  functions (`n_flagged` is the precision proxy of §3.3).  The 5-pattern cap and
  the "capture the shape, not the lines" instruction are the only controls.
* Matches are mapped with the brace/regex enclosing-function heuristic, not a
  parser; matches in macros, global initialisers or K&R-style definitions may
  be unmapped (`raw.unmapped`).
* weggli only looks at C (`.c/.h`) files in C mode and at C++
  (`.cc/.cpp/.cxx/.h/.hpp/...`) files in `-X` mode, and ARVO's `language`
  column describes the *fuzzer* (matio is labelled `c++` for a `.cpp` harness
  on a C library).  The default mode therefore follows the tree's file mix
  (`raw.language_mix`, `raw.default_mode`), and every pattern is run in its
  declared mode plus the other mode when the tree has both kinds of files
  (`raw.run_modes`; a C++-only pattern just fails to parse in C mode, recorded
  as `rc != 0` under `raw.matches[k].per_mode`).  Artifacts are
  `pattern_<k>_<mode>.txt`.
* Function names are what the header spells (`ParserBase::CreateRPN` inside
  `namespace mu {}`), the same convention `touched.py` uses, so they compare
  directly with `sibling_functions`.

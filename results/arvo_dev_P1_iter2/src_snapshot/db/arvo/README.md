# `db/arvo/` — ARVO sibling-pair candidates

Candidate "sibling bug" pairs mined from the ARVO corpus
(`~/data/arvo/arvo.db`, 6138 reproducible OSS-Fuzz bugs) for the PoC-variant
harness benchmark (plan doc `docs/poc-variant-harness-plan-2026-10-29.md`,
section 3.1 steps 1–3). A pair (A, B) is two bugs of the same project where
the *later* fix B touches code that the *earlier* bug A already implicated.
Every record here is a **heuristic candidate**: no LLM has looked at it,
`confirmed` is `false` and `relationship_kind` is `null` until step 4 (the
`project_zero/discover/diff_relate.py` classifier) runs over it.

## Layout

```
arvo/
├── README.md             ← this file
├── cases.jsonl           one line per filtered ARVO case (1992): extracted facts,
│                         so later steps never refetch a diff
├── stats.json            counts for every stage of the last run
├── pairs/
│   ├── index.jsonl       one line per pair (compact)
│   └── <A>__<B>/         A, B = ARVO localIds, A earlier
│       ├── metadata.json
│       ├── fix0.patch    A's fix diff (as fetched from GitHub)
│       └── fix1.patch    B's fix diff
└── tools/
    ├── make_pairs.py     the whole pipeline (filter → fetch → extract → pair)
    ├── make_pairs.sbatch Slurm wrapper (copies the db to /ephemeral, persists the cache)
    ├── fetch.py          polite cached GitHub .patch fetching, fix_commit parsing
    ├── touched.py        diff → touched source files / enclosing functions
    ├── stack.py          crash_output → project stack frames (crash / alloc / free)
    └── test_parsers.py   pytest for the two parsers
```

Field names in `metadata.json` follow `project_zero/pairs` and
`linux_kernel/pairs` (`fix0_commit`, `prior_patch_url`, `affected_files_fix0`,
`affected_functions_fix1`, `shared_files`, ...) with ARVO extras:
`prior_localId` / `later_localId`, `tier`, `shared_functions`,
`shared_functions_via` (which of A's sets each shared function came from),
`fix0_crash_stack` / `fix0_alloc_stack` / `fix0_free_stack` (A's project
frames), `fix_date_order`, `match_via_touched`, and the function-level label
`sibling_functions` = B's touched functions.

## Rule

1. **Filter** (`arvo` table): `language in (c, c++)`, `fuzz_engine = libfuzzer`,
   `sanitizer = asan`, `fix_commit` non-empty, `submodule_bug = 0`,
   `repo_addr` on `https://github.com/`.
2. **Fetch** each fix as `github.com/<owner>/<repo>/commit/<sha>.patch`
   (same bytes as `.diff` plus a mail header that carries the author date).
   `fix_commit` cells hold either one sha (`single`), several newline-separated
   shas (`multi`: the OSS-Fuzz regression range — each is fetched and the diffs
   are concatenated) or `sha1..sha2` (`range`: `compare/sha1...sha2.patch`;
   none occur in this db). Bodies over 2 MB are skipped (`oversized`).
   4 workers, backoff on 429/403/5xx, per-URL cache.
3. **Extract**. From the diff: touched files restricted to
   `.c .cc .cpp .cxx .h .hpp .hh .inc`, and `file::function` for every
   changed line using the *same* enclosing-function heuristics as
   `oss_fuzz/analysis.py` (`DiffAnalyzer._is_header` / `_func_name` /
   `_enclosing_function`, imported, applied to the hunk-local pre- and
   post-image), falling back to git's `@@ ... @@ funcname` context when the
   header lies above the hunk. From `crash_output`: frames
   `#N 0x... in <fn> /src/<...>:<line>` whose path is under `/src/` and not
   under llvm-project / llvm / compiler-rt / the fuzzing engines; split into
   the crash stack, the `previously allocated by` stack and the `freed by`
   stack.
4. **Pair** cases of the same project with `B.localId > A.localId`
   (localId order is a proxy for time; both fix dates are recorded).
   Pairs whose fix commits overlap are skipped (same fix, not a sibling).
   Functions named `LLVMFuzzerTestOneInput` / `LLVMFuzzerInitialize` / `main`
   and files in test / fuzz / example / bindings directories
   (`analysis.py`'s `_NON_LIBRARY_DIRS`) are ignored for matching.
   * `same_function`: B's touched functions ∩ (A's touched functions ∪ A's
     crash / alloc / free frames) ≠ ∅. Touched–touched is compared on the
     full `path::name`; touched–frame on `(basename(path), bare name)` since
     frames carry `/src/<project>/...` absolute paths and demangled C++
     signatures.
   * `same_file_same_class`: not the above, but B and A touch a common
     source file and the first word of `crash_type` agrees
     (`Heap-buffer-overflow READ 4` ~ `Heap-buffer-overflow WRITE {*}`).

## Counts (run of 2026-10-29, `stats.json`)

| stage | cases |
|---|---|
| all rows | 6138 |
| language in (c, c++) | 6138 |
| fuzz_engine = libfuzzer | 4557 |
| sanitizer = asan | 2712 |
| fix_commit non-empty | 2712 |
| submodule_bug = 0 | 2689 |
| repo on github.com | **1992** (204 projects) |

Diff fetching: 1984 ok, 3 oversized (duckdb, inchi, grpc), 2 not found
(usrsctp fork `weinrank/usrsctp` commits gone), 3 partial multi-sha sets
(one sha oversized / empty / 403). `fix_commit` forms: 1856 single, 136 multi
(2–14 shas; 43 have 2, 34 have 3). 1987 cases got a fix date from the patch
header. 27 cases have no project frame in `crash_output` (mostly
llvm-project itself, whose frames live under `/src/llvm-project`, plus
reports with no symbolised frames). 194 cases have no touched function:
114 because the change sits outside any function body (struct / class /
template / table definitions, macros in class scope), the rest because the
diff touches no C/C++ file (`.y/.l`, `.dasc`, docs, CI) or failed to fetch.

Pairs: **3324** from 44,455 same-project candidates (626 skipped as the same
fix commit) — **2100 `same_function`**, **1224 `same_file_same_class`**;
103 projects have at least one pair; 1191 distinct cases appear in some pair.

Pairs per project (top 15): c-blosc2 575, libredwg 402, imagemagick 350,
ndpi 290, openh264 192, wolfmqtt 188, gdal 172, matio 89, mruby 63,
wolfssl 50, opensc 49, wasm3 47, radare2 43, harfbuzz 41, selinux 36.

A's crash class among `same_function` pairs: Heap-buffer-overflow 1290,
UNKNOWN 268, Heap-use-after-free 261, Stack-buffer-overflow 110, Segv 61,
Global-buffer-overflow 31, Heap-double-free 24, Negative-size-param 21,
other 34. (Top exact types: `Heap-buffer-overflow READ 1` 588,
`UNKNOWN READ` 210, `Heap-buffer-overflow READ 4` 119.)

How `same_function` matches arise: 1202 pairs share a *touched* function
(the stronger signal, `match_via_touched = true`), 1537 share a function from
A's crash stack, 203 from A's allocation stack, 0 from the free stack
(a pair can count in several); 898 `same_function` pairs rest on a stack
frame only. Fix-date order over all pairs: 2847 ok, 420 reversed, 57 same
day (same_function: 1802 / 269 / 29).

## Caveats — read before using the pairs

* **localId is not time.** 420 pairs (12.6 %) have B's fix dated *before*
  A's (`fix_date_order = "reversed"`), 57 are same-day; imagemagick alone
  has 153 reversed. Filter on `fix_date_order == "ok"` for anything that
  relies on "nothing after A's fix is visible". Dates are author dates from
  the patch mail header, not commit dates.
* **Fan-out in churn projects.** The heavy projects pair through a handful
  of hub functions: `blosc_d` (176 pairs), `CWelsDecoder::DecodeFrame2`
  (174), `MqttClient_WaitType` (117), `DrawImage` (105),
  `processClientServerHello` (92). A single A pairs with up to 38 Bs. These
  are mostly "many bugs in one big function", not incomplete fixes; the
  step-4 classifier (and sampling per project) is what separates them.
  Matches that come only from A's crash stack (`match_via_touched = false`)
  are weaker still: deep frames like dispatchers appear in every stack.
* **multi-sha fixes are over-approximations.** A `multi` `fix_commit` is
  the OSS-Fuzz regression range, so its concatenated diff can touch far
  more than the fix (362 pairs involve one). `fix_commit_form` tells you.
* **`UNKNOWN` crash class** (`UNKNOWN READ/WRITE`, 268 same_function A's) is
  ASan's label for a SEGV-like wild access; it says little about the bug.
* **Function naming is heuristic** (same heuristics as `analysis.py`): macro
  wrapped headers such as radare2's `Elf_(name)(...)` are unwrapped, but
  multi-line conditions can be mistaken for headers, and C++ methods
  defined inside class bodies often resolve to git's context line.
* `fix0.patch` / `fix1.patch` are copies, so the pair tree is ~200 MB for
  ~21 MB of distinct diffs. The deduplicated cache lives at
  `~/data/arvo/diffs/<localId>.diff` and `/ephemeral/$USER/arvo/diffs/`.
* 2341 of the pairs have A and B on the same fuzz target — expected, since
  the same harness keeps finding bugs in the same code, but it means the
  "second bug" is often one the original harness *did* find later.

## Regenerate

```bash
# unit tests for the two parsers
cd ~/vuln-patch && uv run pytest -q src/db/arvo

# full rebuild (fetches ~2200 GitHub patches; ~10 min; runs on a compute node)
sbatch src/db/arvo/tools/make_pairs.sbatch
# rebuild pairs from the persisted diff cache without touching the network
sbatch src/db/arvo/tools/make_pairs.sbatch --offline
# logs: ~/data/arvo/logs/make_pairs-<jobid>.out

# what the sbatch runs, for a small interactive smoke test (dev-node friendly)
cd src && uv run -m db.arvo.tools.make_pairs --project radare2 --limit 6 \
    --cache-dir /ephemeral/$USER/arvo/diffs --out-dir /ephemeral/$USER/arvo/smoke --no-persist
```

Deterministic given the cached diffs: sorted iteration everywhere, no LLM.

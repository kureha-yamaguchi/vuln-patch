## Question

For a given crashing PoC, can an LLM automatically write fuzzing harnesses
that are useful for variant analysis — i.e. that reach, and ideally crash,
the code a *later* fix in the same project had to touch?

## Dataset: ARVO sibling pairs

ARVO (ARVO-Meta v3.0.0, 6 138 reproducible OSS-Fuzz bugs with a vulnerable
and a fixed Docker image each) filtered to C/C++, libFuzzer, ASan, a single
fix commit on GitHub, no submodule bugs (1 992 cases). A *pair* (A, B) is an
earlier bug A and a later bug B of the same project whose fix touched a
function that A's fix touched or that appeared on A's crash stack
(`tier = same_function`; 2 100 such candidate pairs over 103 projects).
The label of a pair is **B's touched functions** (`sibling_functions`): the
code a later fix had to change. Pairs are heuristic candidates — no human or
LLM confirmed that B is a variant of A — so the label is "code a later fix
touched near A", which is what variant analysis is after, not a certified
incomplete fix.

Every method sees only **A's PoC, A's pre-fix tree, and (P2 only) A's fix
diff**. B is label only.

Split (pre-registered 2026-10-29, seed 20261029, one pair per prior case,
at most three per project, before any pipeline result existed): dev 20, val
20, test 30, ordered reserve. Replacement policy, also pre-registered: a
pair leaves a split only when its PoC does not reproduce in the ARVO image,
the project build fails before any harness is tried, the fixed image is
unusable (the PoC still crashes it, or its build fails), or every LLM call
was refused; the next reserve pair of that split takes its place and the
move is logged (`src/db/arvo/splits_effective.json`).

## Methods

| arm | input | output scored |
|---|---|---|
| **P1** | PoC + vulnerable tree | accepted harnesses (crash the vulnerable build within M=20 attempts, N=5 wanted), then re-fuzzed on the FIXED image |
| **P2** | PoC + tree + A's fix diff | same |
| **S0poc** | PoC + tree, no LLM | the static root-cause region (tree-sitter call graph seeded from the crash frames) |
| **S0diff** | PoC + tree + diff, no LLM | the static region seeded from the diff and the frames |
| **Vanir** | A's fix commit + tree | functions Vanir flags as unpatched (signatures from the fix, scanned over the pre-fix tree) |
| **weggli** | PoC report + diff + tree | functions matched by ≤5 weggli patterns the same LLM wrote from the crash report and the diff (one repair turn for pattern syntax) |

S0 is the key ablation: if B's function is already in the static region, the
LLM's contribution is *reaching it with a crash*, not finding it.

## Metrics (unit: the function, matched by bare name)

- **strong hit** (primary, P1/P2 only): a *library* crash on the FIXED build
  by an accepted harness whose stack contains a sibling function. Crashes
  that are ASan-runtime CHECKs, empty-input crashes or faults inside the
  harness's own code are classified out (`oss_fuzz/fixfault.py`).
- **weak hit** (P1/P2): a sibling function on the crash stack of an accepted
  harness on the vulnerable build.
- **region / flagged hit** (S0 / Vanir / weggli): a sibling function in the
  static region / among the flagged functions. These are *locations a human
  still has to confirm*; every P1/P2 hit is a crash.
- **flagged count** (precision proxy), **cost** (wall seconds, LLM tokens,
  USD at list price), **accepted harnesses**, **refusals**.
- Pairs a method could not score are excluded from its denominator and
  listed with the reason; they are never counted as misses, except that a
  baseline that ran to completion and produced no signature is a miss.

Pre-registered primary comparison: P1 strong-hit rate vs S0poc region-hit
rate and vs the best static baseline, exact two-sided McNemar on the paired
per-pair indicators at n=30, with Wilson 95% intervals. Everything else is
secondary and marked so.

## Prompt refinement (dev / val), before the test split was opened

Three prompt iterations were run on dev (read for failures) and val (the
keep/reject set); a change was kept only if val was not worse on strong hits
and on pairs with ≥1 accepted harness. The test split was never read until
the prompt was frozen (`prompt_iterations/frozen/DECISION.txt`, 13:32 UTC
2026-10-30).

| iteration | what changed | val strong | val accepted pairs | val mean accepted | dev strong | dev mean accepted | verdict |
|---|---|---|---|---|---|---|---|
| 0 | starting prompt | 2/12 | 13/13 | 2.77 | 4/16 | 1.88 | baseline |
| 1 | research framing, explore-before-anchor, verbatim include block | 3/13 | 13/14 | 3.14 | 3/14 | 2.33 | kept |
| 2 | routes-are-what-count, three ways to be distinct, declared-API warning; pipeline: api-distinct gate, no-trigger repair, tree reset | 4/14 | 14/14 | 4.29 | 8/18 | 4.74 | kept provisionally (crib artefact on 6 pairs) |
| 2b | same prompt as 2, fixed infrastructure (crib compile step, SHA-1 check, refusal fallback chain) | 4/15 | 15/15 | 4.47 | 8/18 | 4.26 | **frozen** |

Full tables: `tables/{dev,val}_iter{0,1,2,2b}.md`; per-iteration notes with
the failure reading that designed the next prompt: `prompt_iterations/*/notes.md`.
Cost (`tables/devval_cost.md`): iteration 1 cost $2.06 per scorable dev pair
and $1.40 per val pair; iteration 2b $0.95 and $1.28 (fewer attempts per
accepted harness, more pairs scorable).

Caveat on iterations 0–2: for projects whose build script compiles the
harness to an object before linking (lcms, imagemagick, wasm3, htslib,
selinux, libxml2) the learned relink command was link-only, so every
harness after the first was the first harness's binary. Six dev/val pairs
in iterations 0–2 carry that artefact; 2b and the test run do not.

## Held-out test (30 pairs), frozen prompt, 2026-10-30

All numbers from `tables/test.md` (per-pair table there), `tables/test_stats.md`,
`tables/test_cost.md`. Every pair is scorable for every method (30/30).

| method | strong hit (library crash on FIXED build in a sibling fn) | weak hit (sibling fn reached on vulnerable build) | sibling fn in static region / flagged | mean functions flagged or reached | accepted harnesses (mean of 5 wanted) | pairs with any library crash on FIXED build | mean wall s / pair | mean LLM tokens / pair |
|---|---|---|---|---|---|---|---|---|
| **P1** PoC only | **11/30 (37%)** | 27/30 (90%) | – | 24.1 | 4.53 | 15/30 | 1417 | 297k |
| **P2** PoC + fix diff | 8/30 (27%) | 25/30 (83%) | – | 18.4 | 4.20 | 14/30 | 1367 | 258k |
| S0poc (static, PoC) | – | – | 27/30 (90%) | – | – | – | 14 | 0 |
| S0diff (static, PoC + diff) | – | – | 28/30 (93%) | – | – | – | 15 | 0 |
| Vanir (fix commit) | – | – | 6/30 (20%) | 1.9 | – | – | 42 | 0 |
| weggli (LLM-written patterns) | – | – | 15/30 (50%) | 9.3 | – | – | 20 | – |

### Pre-registered primary comparison

P1 strong-hit rate vs S0poc region-hit rate, exact two-sided McNemar on the
30 paired indicators:

| | rate | 95% Wilson CI |
|---|---|---|
| P1 strong | 11/30 (37%) | 22–54% |
| S0poc region | 27/30 (90%) | 74–97% |

Discordant pairs: P1-only 1, S0poc-only 17, **p < 0.001 in favour of the
static region**. The LLM harnesses crash a sibling function on the fixed
build in about a third of pairs; the static root-cause region built from the
same PoC already *contains* that function in nine tenths. In 27 of the 30
pairs the sibling function is on or next to the PoC's own crash path, so
locating it needs no LLM; what the LLM adds is a second, independent crash
through it on the fixed build, and it does that in 11 pairs (10 of which are
also region hits; matio 42491693 is the one pair P1 hits and S0poc misses).

### Secondary comparisons (all n = 30, exact McNemar)

| A | B | A rate | B rate | A-only / B-only | p |
|---|---|---|---|---|---|
| P1 strong | weggli flagged | 11/30 (37%) | 15/30 (50%) | 5 / 9 | 0.42 |
| P1 strong | Vanir flagged | 11/30 (37%) | 6/30 (20%) | 8 / 3 | 0.23 |
| P1 weak | S0poc region | 27/30 (90%) | 27/30 (90%) | 0 / 0 | 1.00 |
| P1 weak | weggli flagged | 27/30 (90%) | 15/30 (50%) | 13 / 1 | 0.002 |
| P1 weak | Vanir flagged | 27/30 (90%) | 6/30 (20%) | 22 / 1 | < 0.001 |
| P2 strong | S0diff region | 8/30 (27%) | 28/30 (93%) | 0 / 20 | < 0.001 |
| P2 strong | P1 strong | 8/30 (27%) | 11/30 (37%) | 1 / 4 | 0.38 |

Reading: against the two static *baselines* (Vanir, weggli) the LLM
harnesses are not distinguishable on strong hits at n = 30 (point estimates
above Vanir, below weggli; both intervals overlap), and they are clearly
ahead on weak hits — but see the caveat on weak hits below. Giving the model
A's fix diff (P2) did not help: fewer strong hits than P1 (8 vs 11; 1 pair
P2-only, 4 P1-only) and fewer accepted harnesses, with S0diff covering 28/30
statically.

### Per-arm detail

- **Acceptance**: P1 accepted ≥1 harness on 30/30 pairs (mean 4.53 of 5);
  P2 on 29/30 (libavc 42523611, a 210-function region: P2 0/20 — 11 compile
  errors, 9 compiled-but-silent; P1 1/20). Attempt buckets P1 (253
  attempts, `arvo_test_P1/triage.md`): accepted 54% (api-distinct 23%,
  signature-distinct 17%, coverage-distinct 14%), repeat-known-path 18%,
  compiled-but-silent 11%, compile error 11%, refused 4%, infra 2%, no code
  block 1%. P2: accepted 53%, silent 15%, repeat 15%, compile error 14%.
- **Fixed-build crashes**: P1 15/30 pairs have at least one accepted harness
  whose library crash survives on the fixed build (P2 14/30); 3 further
  fixed-build crashes per arm were classified out as harness/empty-input
  faults (`fixfault.py`). A fixed-build crash in a sibling function (the
  strong hit) is the subset in 11 / 8 pairs.
- **Strong-hit pairs, P1**: radare2 42474270, mruby 42522938, kamailio
  42505797 and 42501146, assimp 42513776, openjpeg 42493593, gpac 42532650,
  pcl 42494680, quickjs 414962711, matio 42491693, espeak-ng 42497197.
  P2: radare2, libexif 42500619, mruby 42522938, kamailio 42501146, assimp
  42513776, gpac 42532650, matio, espeak-ng.
- **Refusals**: P1 10 refused calls (openjpeg 42493593 ×9, opencv ×1), P2 4
  (llama.cpp ×4); the fallback chain recovered every pair, 0 pairs lost.

### Cost (`tables/test_cost.md`; Claude Opus 5.5 list price, 2026-10-30)

| arm | prompt tokens | completion tokens | USD | USD / pair | wall s / pair |
|---|---|---|---|---|---|
| P1 | 8.24 M | 0.67 M | 46.26 | 1.54 | 654 |
| P2 | 7.19 M | 0.54 M | 39.59 | 1.32 | 687 |

The static methods cost seconds and no tokens (S0 14 s, Vanir 42 s, weggli
20 s per pair; weggli's pattern-writing calls are a few thousand tokens).

### Replacements applied to the test split (pre-registered policy)

`src/db/arvo/splits_effective.json` records every move. Before the pipeline
ran on test: 42516625 and 42533286 (PoC does not reproduce) → 372765426,
42505797; 42534528 (no harness source in the image) → 42497197. After the
P1/P2 run, four pairs whose project build fails in the ARVO image before any
harness is tried: ndpi 42487587 (libpcap tarball missing) → libexif
42500619; serenity 42493228 (cross toolchain missing) → gpac 42532650;
libjxl 42509777 (build.sh `sed` on a moved `meson.build`) → upx 42532364;
ntopng 42524653 (json-c `mkdir build` exists) → llama.cpp 42537424. Reserve
pairs skipped on the way, in order: file 42516392 (PoC does not reproduce),
serenity 42498039 (same toolchain fault). Replacement pairs were run with the
same frozen prompt and settings; three further reserve pairs that were run
ahead but not reached in order (mosquitto, libdwarf, jq) are not used.

Six test pairs (poco 372765426 and 389754841, opencv 387626408, quickjs
414962711, libspdm 42533893, gpac 42536751) first failed for a fault of
*our* sandbox, not the image — OSS-Fuzz's `compile` runs `sysctl -w
vm.mmap_rnd_bits=28` and the key does not exist under gVisor — and were
re-run after the runner learned to shim `sysctl`; their original aborted
directories are kept in `arvo_test_P*_sysctl_orig/`. These are not
replacements.

## Caveats (read before quoting a number)

1. **Weak hits are not independent of the static region.** A weak hit is a
   sibling function on an accepted harness's crash stack or in its coverage
   dump; coverage is only folded in for region functions, and the region is
   seeded from the same crash frames, so weak ⊆ region ∪ {stack frames}.
   The 0/0 discordance with S0poc is by construction, not a finding. Only
   the strong hit is an LLM-specific result.
2. **Pairs are heuristic candidates.** "Sibling functions" are the functions
   B's fix touched; nobody confirmed B is a variant of A. A pair where B's
   fix touched A's crash function for an unrelated reason counts as a hit
   for every method alike.
3. **Bare-name matching** is lenient (`parse` matches `parse` in any file);
   it is applied identically to every arm.
4. **Fixed-build fault classification** (`fixfault.py`) is heuristic: 3
   fixed-build crashes per arm were discounted as harness or empty-input
   faults. If any of them were real library crashes in a sibling function,
   the strong-hit rate would be higher; none of the discounted ones was.
5. **Baselines run on different inputs**: Vanir needs A's fix commit (which
   P1 never sees), weggli sees the crash report and the diff; S0diff sees
   the diff. Only P1 vs S0poc is like-for-like on input.
6. **n = 30**: the primary comparison is decisive, the secondary ones are
   not. Wilson intervals are wide (±15–18 points).
7. **Dev/val iterations 0–2** carry the crib-relink artefact on six pairs
   (above); iteration 2b and the test run do not. The val iteration-0 prompt
   variant lacked the research framing that dev had.
8. **Dev/val unscorable pairs were not replaced** (only test pairs are,
   by the policy): four val pairs never built in their image.
9. **Infrastructure changed during the test run**, twice, in ways that only
   decide whether a project builds at all (sysctl shim; harness directory
   kept across tree resets). The prompt, model, N, M, timeouts and the
   acceptance gate were frozen before the split was opened and never
   changed. upx 42532364 stops after one accepted harness per arm because its
   build script re-applies a patch and a second build cannot be made in the
   image without discarding the image's own uncommitted changes.
10. **OSS-CRS demo** (`../oss-crs/README.md`) was exercised on libxml2 in
    full mode (3/3 harnesses, PoV reproduced); delta mode and
    `required_llms` were not exercised.

## Where everything is

- Pipeline: `src/oss_fuzz/run_poc.py` (entry), `campaign.py` (acceptance
  gate), `prompts.py` (frozen = `prompt_iterations/frozen/prompts.py`),
  `arvo.py` (ARVO image runner), `fixfault.py` (fixed-build triage).
- Benchmark: `src/benchmarks/arvo_variant/` (`modal_app.py` driver,
  `report.py`, `stats.py`, `cost.py`, `triage.py`, `effective_split.py`,
  `baselines/`), launched with `scripts/arvo_sweep.sbatch` /
  `scripts/modal_job.sbatch`.
- Runs: `arvo_test_P1`, `arvo_test_P2`, `arvo_test_S0_poc`,
  `arvo_test_S0_diff`, `baselines_test`, `arvo_fixscreen_test`; dev/val
  `arvo_{dev,val}_P1_iter{0,1,2,2b}`.
- Tables: `tables/test.{md,json}`, `tables/test_stats.md`,
  `tables/test_cost.md`, `tables/test_prelim/` (the 20-pair view before the
  sysctl re-runs and replacements), `tables/{dev,val}_iter*.md`,
  `tables/devval_cost.md`.
- Log of decisions in order: `../docs/poc-variant-progress.md`; plan and
  pre-registration: `../docs/poc-variant-harness-plan-2026-10-29.md`.

## Answer to the question

Yes, mechanically: from a PoC and the pre-fix tree alone, the pipeline
produced an accepted (vulnerable-build-crashing) harness on every one of 30
held-out pairs, 4.5 per pair on average, for about $1.50 and 11 minutes a
pair, and in 11 of 30 pairs one of those harnesses crashes the fixed build
inside a function a later fix had to touch. As a *locator* of where the
sibling bug is, it adds nothing over the static root-cause region built from
the same PoC (90% vs 37%, p < 0.001), and at n = 30 it is not
distinguishable from Vanir or LLM-written weggli patterns on that strong
metric. Its value is the crash, not the location: every strong hit is a
reproducible fixed-build crash with a harness and an input, which the static
methods never provide. The fix diff did not help (P2 ≤ P1).

Stopping rule (plan §4b): all four items hold — pipeline on pilot, held-out
table with the six arms, pre-registered comparison with McNemar and Wilson
intervals, OSS-CRS demo on libxml2. The next step is the registry pull
request to `ossf/oss-crs`.

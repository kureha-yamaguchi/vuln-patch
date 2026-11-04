# Plan: PoV → root-cause-conditioned harness set → incomplete-patch verdict

Written 2026-10-30. Supersedes the *benchmark framing* of
`poc-variant-harness-plan-2026-10-29.md` (whose pipeline, dataset mining and
infrastructure are reused unchanged). Status: **proposal, nothing run yet**.
The companion plain-language spec is the artifact "Patch Completeness Plan".

## 0. The task, stated precisely

**Input.** A proof of vulnerability (PoV: a crashing input, or for a semantic
bug a failing input plus the observed-vs-expected behaviour) and the target
codebase *before* the patch.

**Output.** A set of N valid fuzzing harnesses, each an OSS-Fuzz-style
`LLVMFuzzerTestOneInput` target, conditioned on the root cause of the bug: the
set must exercise the flawed assumption from several entry points, not merely
replay the PoV's path.

**Downstream use.** A fuzzing engine runs the harness set against a *candidate
patch build*. If a harness still triggers the root cause there, the patch is
incomplete (a bandage, or a sibling bug left open). The tool's quality is
therefore the quality of that verdict, so the **primary metric is F1 of the
"incomplete" verdict over a set of patches with known completeness labels.**
Location recall against the later fix (the 2026-10-29 primary metric) becomes
a secondary diagnostic.

**Two workflows.** Crashing bugs have a free oracle: the sanitizer reports the
fault. Semantic bugs do not: the program returns a wrong answer and nothing
notices unless the harness itself carries the check. The existing
`oss_fuzz/bugclass.py` already splits records this way (`kind` ∈ {crashing,
semantic}, `oracle` ∈ {sanitizer, project-assert, harness}) and
`prompts.py` already forks on it; this plan gives each fork its own dataset,
acceptance test and iteration loop.

## 1. Ground truth with negatives: the three-build design

The 2026-10-29 benchmark ran only on pairs that *have* a later fix, so every
item was a positive and F1 was undefined. Each ARVO sibling pair (A, B) in fact
supplies three buildable trees, all already in ARVO images:

| build | tree | label for A's root cause |
|---|---|---|
| **V** | A's vulnerable image (before A's fix) | harnesses are generated and accepted here |
| **P_inc** | A's fixed image (A's fix only) | **incomplete** — the project had to fix B later in code A implicated |
| **P_com** | B's fixed image (A's fix + B's fix) | **complete** with respect to this sibling |

Harnesses are generated **once** from (PoV_A, V). The same set is then run on
P_inc and on P_com. That gives one positive and one negative item per pair,
with the same project, the same harnesses and the same latent unrelated bugs on
both sides, so a crash that appears on P_inc *and* P_com is attributable to
something other than A's root cause and is not counted as evidence of
incompleteness. This paired design is also the labelled data needed to
calibrate a deployment-time **same-root-cause filter** (§4), where P_com does
not exist.

Two additional negative sources, used as a robustness check rather than in
the primary F1:

- **Natural negatives.** ARVO bugs whose crash-stack and fix-touched functions
  were not touched by any later fix for ≥ 2 years (`cases.jsonl` +
  `pairs/index.jsonl` already carry what is needed). Label *complete*,
  with the caveat that absence of a later fix is weak evidence.
- **Decoy patches.** For a positive pair, the P_com tree with B's fix
  *reverted* is P_inc again; not new information, so not used. Instead a
  P_inc tree with A's fix hunk partially reverted (the "half patch") is a
  guaranteed-incomplete synthetic positive for sanity-checking the detector's
  sensitivity. Synthetic only; reported separately.

**The negative label, tightened (added 2026-10-30, transferred from the
Project Zero write-up, `src/baseline_llmjudge/README.md` §11).** "Complete"
is an absence of evidence: nobody showed that B's fix closed A's root cause,
only that no *later* fix in the corpus touched that code again. Three rules
make the label as strong as the corpus allows, and the report says which
items rest on which rule.

1. **Chain end.** If the pair index holds a later pair (A, C) with C's fix
   after B's, then B's build is *not* complete with respect to A's root cause
   (the project fixed A's code once more). P_com is therefore the fix image of
   the **latest** sibling of A in the index (`B*`), not of the B the split
   happened to sample; B remains the positive-side label source for P_inc.
2. **Exclusion (the Project Zero rule).** A fix that is itself the *prior* of
   another pair in the index — the project went on to fix code *it*
   implicated — is not a valid complete build. In the frozen splits B is such
   a prior in 12/20 dev, 9/20 val and 13/30 test pairs. Items whose B* is a
   prior elsewhere are **excluded from the primary negative class** and
   reported as a secondary "weak negative" set; the primary F1 uses the
   remaining negatives only, with the positive class unchanged (every P_inc
   is a positive).
3. **Tiering by clean history.** Each remaining negative is tagged with the
   fuzz-years between B*'s fix date and the last ARVO fix in the same project
   (gold ≥ 2 y, silver 1–2 y, bronze < 1 y). Headline F1 is reported on all
   primary negatives and on gold only.

4. **Architecture (found in the first smoke run).** ARVO has no
   architecture column, but OSS-Fuzz also builds i386 targets and their
   images hold 32-bit binaries, which Modal's gVisor sandbox cannot execute
   (`Exec format error`; the project's own `configure` then fails with
   "cannot run C compiled programs"). The word size is read off the
   sanitizer report (8-hex-digit stack addresses = i386; 247 of 6138 ARVO
   cases). The chain end skips i386 images; a runnable B* that is *not* the
   true chain end (a later i386-only fix of A's code exists) is a
   superseded build and counts only as a weak negative; an item with no
   runnable later fix has no P_com and is positive-only. Every run that
   cannot execute its binary records `abstain: image_unrunnable` instead of
   "clean".

A crash on P_com that passes the same-root-cause filter goes into a
**disputed** bucket rather than straight to "false positive": it is either a
still-open third sibling or an unrelated crash, and only a run on project
HEAD (and a bisect between B* and HEAD) settles it. F1 is reported as an
interval: disputed counted as FP (lower bound) and as TP-by-later-evidence
(upper bound). The tooling for this is `benchmarks/patch_completeness/items.py`
(chain, exclusion, tiers; output `db/arvo/completeness_items.json`).

**Known problems and how they are scored.**
- P_com is a median 71 days, up to 3 years, after P_inc; harnesses may not
  compile against it (API drift). A harness that fails to build on a candidate
  patch **abstains**. An item where *all* harnesses abstain is scored as the
  conservative verdict *complete* and reported in a separate abstain-rate
  column. Target: abstain rate < 20 %.
- P_com may itself contain a third, still-open sibling. A crash on P_com that
  the same-root-cause filter attributes to A's root cause is a false positive
  by the label but possibly a true finding; these are listed for manual review,
  not silently rescored.
- Pair labels are heuristic ("later fix touched implicated code"). Step 4 of
  the dataset plan — the `diff_relate.py` classifier confirming same root
  cause — runs over dev/val/test pairs before the test run, and pairs it
  rejects are replaced from the reserve under the existing replacement policy.

## 2. Two tracks, two datasets

### Track C — crashing bugs (oracle: sanitizer)

Dataset: the existing ASan sibling pairs (`splits_effective.json`: dev 20,
val 20, test 30, reserve). Acceptance of a harness on V is unchanged: it must
produce a *library* crash (fixfault triage), distinct from the set already
accepted by signature, coverage or API. Verdict on a patch build: any accepted
harness produces a library crash within budget T that passes the
same-root-cause filter.

### Track S — semantic bugs (oracle: the harness)

ARVO under ASan contains no incorrect-result bugs. The closest C/C++ material
is the **silent-under-ASan** slice of the same corpus: MSan
`Use-of-uninitialized-value` (1183 cases), UBSan `Index-out-of-bounds` (238),
`Bad-cast` (70), integer-overflow family. These bugs do not crash a plain or
ASan build; the harness must either carry an explicit check (the semantic
template) or the build must switch sanitizer. Mining sibling pairs from this
slice uses `db/arvo/tools/make_pairs.py` with the sanitizer filter relaxed
(expected yield: a few hundred pairs; dev 20 / val 20 / test 30 by the same
split rules).

For *true* incorrect-result bugs the repo already has the Defects4J semantic
split (Java, `suites/splits/semantic_split.jsonl`) and a working Java
pipeline with harness-carried oracles. OSS-CRS supports Jazzer targets, so
this set is used as the **prompt development bed for oracle writing**; the
C/C++ silent-bug slice is where the resulting prompt is validated and tested
in the same OSS-Fuzz tooling as Track C. The write-up must say plainly that
Track S's C/C++ test set is a proxy.

Acceptance of a semantic harness on V has one more gate than Track C:
1. the oracle fires on the PoV (reaches the root cause and the check trips);
2. **false-alarm screen**: the oracle must *not* fire on the project's seed
   corpus / existing fuzzer's corpus for that target (≥ 100 inputs). A harness
   whose check fails on benign inputs is rejected with the failing input fed
   back as a repair turn.

### What is common to both

- N = 5 accepted harnesses, M = 20 attempts, acceptance distinctness as today.
- Root-cause conditioning is made explicit: before writing code the model
  states (a) the violated invariant, (b) the functions that must uphold it,
  (c) the entry points that reach them. This statement is stored and is what
  "conditioned on the root cause" means operationally; the ablation in §5
  tests whether it matters.
- Static tools are inputs, not competitors: Stage-1 candidates from the
  static region, weggli patterns and Vanir signatures are passed as *targets
  to aim for*, with an on/off ablation on dev.

## 3. Baselines the harness set must beat

| id | verdict method | why it is needed |
|---|---|---|
| **B0 existing fuzzer** | the project's own OSS-Fuzz target(s), PoV as seed, same budget T, on P_inc vs P_com | the null hypothesis: "just keep fuzzing" — ~70 % of ARVO siblings were found by the same target |
| B1 PoV replay | PoV on the patch build | current practice; always says *complete* once the fix works |
| B2 static region / weggli / Vanir | cannot produce a verdict | kept on the secondary location metric only, and as Stage-1 inputs |
| B3 harness set, no root-cause statement, no targets | ablation | isolates what conditioning adds |

Pre-registered success criterion: Track C test F1 exceeds B0 F1 by ≥ 0.15
with McNemar p < 0.05 on the paired items; Track S reported against B0 with
the right sanitizer build (MSan/UBSan) so B0 is not handicapped.

## 4. The same-root-cause filter (deployment-time attribution)

In deployment there is no P_com; the tool must decide whether a crash on the
candidate patch is *A's* root cause. Filter candidates, each cheap:
- shares ≥ 1 frame with PoV_A's crash stack (project frames only);
- same sanitizer bug class as A (`Heap-buffer-overflow` ~ `… WRITE`, as the
  pairing rule already normalises);
- crash location inside the static root-cause region of A;
- the harness's own root-cause statement names the crashing function.

Calibration: on dev+val paired items, crashes on P_inc that vanish on P_com
are labelled *related*, crashes present on both *unrelated*. Choose the
filter combination maximising dev F1; freeze before test. The four off-label
fixed-build crashes from the 2026-10-30 test run are the first manual check.

## 5. Iteration protocol (per track, pre-registered)

> **Decision log (2026-10-31, after the dev T=60 run, before val):** primary
> verdict = `region` filter at T = 3600 s (a crash counts only if one of its
> top-3 frames is in A's root-cause region); `none` reported as the
> unconditioned upper bound, `frame` as the strict variant; B0 at the same
> budget. Harness aborts raised directly from `LLVMFuzzerTestOneInput` are
> oracle claims, not crashes. Dev: harness region F1 0.70 vs B0 0.55 (n = 32,
> McNemar p = 1.0, CI [0.57, 0.81]); none of the 8 disputed P_com crashes is
> A's root cause surviving (2 label-disputed chain ends, both bronze). See
> docs/patch-completeness-progress.md.
>
> **Val (2026-10-31 08:00 UTC): region filter reverted.** Val F1 region 0.41
> < B0 0.48; unfiltered 0.61 > B0 0.48 (dev 0.70 > 0.55). Primary verdict =
> unfiltered crash on the patched build at T = 3600; frame/region/class
> reported as variants. The loss is recall (28 % abstain + 6 positives
> never crashed), which is the prompt-iteration target, not the filter.
> **T fixed at 900 s** (dev F1 0.61 → 0.68 → 0.68 → 0.70 at 300/900/1800/
> 3600 s; first gain < 0.05 after 900 s); T = 3600 reported as variant.

1. **Fuzz budget sweep on dev only**: T ∈ {5, 15, 30, 60} min per harness on
   P_inc/P_com. Run once at 60 min recording time-to-first-crash per harness
   and per build; the F1 at each smaller T is read off that one run (a crash
   counts at T iff it arrived within T). Pick the smallest T past which dev
   F1 gains < 0.05. Fixed thereafter.
2. **Iteration loop**, max 4 iterations per track, one prompt change per
   iteration, logged in `results/prompt_iterations/<track>/<k>/`:
   - run dev → `triage.py` buckets + confusion matrix (TP/FP/FN/abstain) per
     item;
   - read dev failures only; propose one change (candidate levers: root-cause
     statement wording; target list from static tools; "crashes already
     collected, use a different entry API" dedup; built-no-trigger repair turn;
     for S: oracle contract wording, false-alarm repair);
   - run val; **keep iff val F1 ≥ previous kept val F1 and val abstain rate
     does not rise by > 5 points**; otherwise revert. Stop early after two
     consecutive non-kept iterations.
3. **Freeze** prompts, T and filter; **test once** on 30 pairs per track
   (60 items each). Report F1, precision, recall, abstain rate, B0 and B3
   alongside, paired McNemar, bootstrap CI; secondary location metric.
4. **Stopping rule**: the test run is reported whatever it shows. No
   iteration 5, no post-hoc metric changes; the location-metric results of
   2026-10-30 remain in the README as the pre-registered comparison they were.

## 6. OSS-CRS packaging

`oss-crs/` already builds a CRS image and ran libxml2 end to end (full mode).
Additions:
- **delta mode** (`crs.yaml` `modes: [full, delta]`): input = PoV + base
  commit + candidate patch diff; the CRS builds V and the patched tree, runs
  the harness set on both, and emits `verdict.json` {incomplete | not_shown |
  abstain, crashing inputs, attributed function, filter evidence} plus the N
  harnesses as ordinary OSS-Fuzz targets under `/out`.
- `required_llms` populated; bug-kind detection chooses Track C or S
  automatically from the PoV (sanitizer report present → C; failing-test or
  expected/actual output → S).
- Registry PR to `ossf/oss-crs` after the test run, not before.

## 7. Budget, timeline, risks

**Cost estimate.** Harness generation ≈ $1.5 and 11 min per pair (2026-10-30
measurement); fuzzing is compute only. Per track: dev 20 × (1 sweep + 4 iters)
+ val 20 × 4 + test 30 ≈ 210 pair-generations ≈ $320 LLM; both tracks ≈ $650
plus Modal compute (≈ 2 × 210 × 2 builds × T). Fits the existing Slurm→Modal
drivers; no new infrastructure.

| week | work |
|---|---|
| 1 | three-build items for the existing dev/val/test pairs; B0 and B1 on them; same-root-cause labels from P_inc/P_com; run `diff_relate.py` over the pairs; fuzz-budget sweep on dev |
| 2 | Track C iterations 1–4 on dev/val; filter calibration |
| 3 | Track S: mine silent-bug pairs, build their three-build items; oracle prompt on Defects4J semantic dev; iterations on the C/C++ dev/val |
| 4 | freeze; test both tracks once; write-up; delta mode in `oss-crs/` |
| 5 | OSS-CRS delta-mode end-to-end on one pair; registry PR |

**Risks.** (1) P_com compile drift makes abstain dominate for old pairs:
mitigate by preferring pairs with gap ≤ 1 year at split time (pre-registered
now, before any run). The chain-end rule pulls the other way (B* is later
than B); the item table records both gaps so the trade-off is visible. (2) B0 wins: then the honest result is that an LLM
harness set adds nothing over continued fuzzing, and the tool's value is the
packaging of that check inside the CRS; the plan reports it either way.
(3) Track S's proxy dataset is weak: say so; Defects4J semantic provides the
real incorrect-result evidence, in Java. (4) Model refusals: the fallback
chain exists; count refusals per track. (5) Labels: the classifier pass in
week 1 is the control.

## 8. What is deliberately not in scope

Exploitability, patch synthesis, multi-language beyond C/C++ (+ Java only as
Track S's development bed), and any change to the 2026-10-30 results.

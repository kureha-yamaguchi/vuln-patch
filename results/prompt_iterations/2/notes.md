# Iteration 2 — verdict: KEEP (provisional; confirmed or revised by 2b)

Prompt: `prompts.py` here (diff from iteration 1 in `diff_from_iter1.patch`).
Pipeline changes made with it (all read off dev iteration-1 failures, see
`../1/notes.md`): api-distinct third chance in the acceptance gate, refusal
retry (restated framing — later shown useless and replaced, see
`refusal_ablation.md`), no-trigger repair turn, guessed-API warning, tree
reset before rebuilds. Runs: `arvo_dev_P1_iter2`, `arvo_val_P1_iter2`
(jobs 45404 / 45405, 06:29–10:29 UTC).

Val (`val_compare.md`, iteration 1 → 2): strong 3 → 4, weak 9 → 10, pairs
with ≥1 accepted 13 → 14 (poco 42504591 now builds thanks to the tree
reset; gdal 42484371 lost to a Modal sandbox shutdown, gdal 42480771 went
from 0 accepted to a strong hit), mean accepted 3.14 → 4.29, mean attempts
11.4 → 9.1, tokens/pair 216k → 168k. Not worse on the primary metric or on
acceptance → kept.

Dev (`dev_compare.md`): strong 3/14 → 8/18, weak 11/15 → 14/19, mean
accepted 2.33 → 4.74; libredwg's three pairs now run (build-cwd fallback);
wasm3 42496369 0/20 (built_no_trigger ×20) and libexif 42500232 (refused
×4) are the two scorable misses/losses. Attempt buckets: accepted 54%
(api 29%, signature 18%, coverage 7%), built_no_trigger 20%,
repeat_known_path 13%, compile_error 6%, llm_refused 6%.

Caveat discovered after the run (progress log, 07:50): on lcms 42513797
(val), imagemagick 42473556 / 42503150, wasm3 42496369, htslib 42483574 and
selinux 42493454 (dev) the relink "crib" rebuilt the first harness's object
for every later harness, so their api-distinct acceptances in this run are
unbuilt sources and their fixed-build crashes are the first harness's. The
tables above therefore overstate acceptance on those six pairs; iteration
**2b** re-runs the identical prompt with the fixed infrastructure and is
the val reference used for the freeze decision.

# Iteration 1 — verdict: KEEP

Prompt: `prompts.py` here (= live prompt at launch of `arvo_dev_P1_iter1` /
`arvo_val_P1_iter1`, 2026-10-30 ~04:00 UTC). Changes from iteration 0 (see
`../0/diff_to_iter1.patch`): research-context framing in the system message,
`_explore_before_anchor_block` once the set has a crash or coverage, include
block "verbatim and first" rule.

Val (the keep/reject set, `val_compare.md`): strong hits 2 → 3, weak 8 → 9,
pairs with ≥1 accepted harness 13 → 13, mean accepted 2.77 → 3.14, library
crash on the fixed build 7 → 8 pairs, fault crashes 16 → 11, tokens/pair
244k → 216k. Not worse on the primary metric or on acceptance → kept.

Dev (read for failures only, `dev_compare.md`, `../../arvo_dev_P1_iter1/triage.md`):
strong 4/16 → 3/14 (gdal 42500232 lost to three consecutive refusals;
imagemagick 42472871 to a rebuild failure), weak 12/17 → 11/15, mean
accepted 1.88 → 2.33. Attempt buckets: repeat_known_path 65%, accepted 16%,
built_no_trigger 7%, compile_error 5%, llm_refused 3%, infra 3%.

Failure reading that designed iteration 2:
1. 7 of 15 scorable dev campaigns spent 18–19 attempts on "re-finds a known
   crash along a known path". The iteration-1 prompt told the model that
   "function coverage reached before the crash" makes a harness count, but
   the gate could not see it: libFuzzer records observed PCs only after a
   run that returns, and with the PoC as the first input every run dies in
   it, so `-print_coverage=1` reports every function UNCOVERED (verified in
   `verify_vp_harness_2.log` of htslib 42483574) and the crash stack is the
   same for every harness on a single-entry library.
2. Refusals (`category='cyber'`) are sporadic: the same prompt family passes
   on one attempt and is declined on the next; three in a row ended gdal
   42500232 (a strong hit in iteration 0) and radare2 42475353.
3. Rebuilds fail in trees the first build already used (harfbuzz `mkdir`
   without `-p`, imagemagick `make install`, radare2 link) — 3 dev campaigns
   stopped at 1 accepted harness after attempt 2.
4. wolfmqtt 42486540: 9 compiled-but-silent harnesses (the byte→API mapping
   drifted from the reference harness) and 4 builds broken by guessed API
   names (`MqttClient_SetPropertyCallback`, `enable_eof`).

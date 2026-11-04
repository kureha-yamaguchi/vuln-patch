# Patch-completeness benchmark — progress log

Plan: `docs/patch-completeness-plan-2026-10-30.md`. Code:
`src/benchmarks/patch_completeness/`. Nothing here changes the 2026-10-30
location-metric results in `results/README.md`.

## 2026-10-30 (evening) — week-1 infrastructure

- **Negative label tightened** (plan §1, transferred from the Project Zero
  write-up): P_com is the fix image of the chain-end sibling B* (latest
  same_function later sibling of A with `fix_date_order == ok`); items whose
  B* is itself the prior of another pair are *weak* negatives, excluded from
  the primary F1; primary negatives are tiered by clean fuzz-years after B*
  (gold ≥ 2 y, silver 1–2 y, bronze < 1 y, measured against the last ARVO
  asan fix date in the project). `items.py` →
  `src/db/arvo/completeness_items.json`.

  | split | pairs | primary neg | weak | no P_com (i386 only) | P_com moved to B* | gold/silver/bronze | median gap A→B* (d) | gap > 1 y |
  |---|---|---|---|---|---|---|---|---|
  | dev | 20 | 12 | 5 | 3 | 10 | 4 / 3 / 5 | 307 | 6 |
  | val | 20 | 17 | 1 | 2 | 9 | 4 / 2 / 11 | 154 | 7 |
  | test | 30 | 28 | 2 | 0 | 10 | 4 / 1 / 23 | 102 | 10 |

  (Numbers after the i386 rule below; before it dev had 15 primary
  negatives, val 18, test 28.)

  The chain-end rule absorbs most of the "B is a prior elsewhere" cases
  (11 / 8 / 11 pairs per split): when B's later pair's C also pairs with A,
  C simply becomes B*. Bronze dominates because the ARVO corpus ends soon
  after many B* fixes (clean_years 0.0 = B* is the project's last ARVO fix).

- **Run stage** (`oss_fuzz/run_poc.py --stage fix`, extended): B0 baseline
  (`--b0-seconds`, stock target PoC-seeded, run from a copy made before any
  harness build overwrites `/out/<target>`), B1 (PoC replay, as before),
  per-harness binaries copied aside so fuzz runs overlap (`--jobs`), PoC
  export (`--export-poc`) so a later sibling's image can be given A's PoC
  (`--poc`), a stock compile when A's target is missing from B*'s image,
  explicit `abstain` reasons (`stock_target_missing`, `no_harness_source`,
  `build_failed`), time-to-first-crash (`RunOutcome.elapsed`) and crash
  evidence (type, frames, locations) on every crashing run.
- **Driver** `benchmarks/patch_completeness/modal_app.py`: one Sandbox per
  (item, build) on `n132/arvo:<A>-fix` (P_inc) and `n132/arvo:<B*>-fix`
  (P_com); harness sets resolved from the frozen-prompt runs
  (`harness_sets.py`; dev libexif 42500232 falls back to iter0b, val gdal
  42484371 to iter1; four val priors have no accepted harness anywhere and
  will abstain on the harness arm). No LLM call.
- **Scoring** `score.py`: verdicts per build at every budget T from one
  long run; F1/P/R/abstain for `harness:<filter>`, B0, B1; filter candidates
  (PoC-frame overlap, static-region membership, bug class, combinations);
  paired-event calibration (P_inc crash absent on P_com = related);
  disputed P_com crashes listed; exact McNemar harness vs B0; bootstrap CI.
  Offline tests: `src/oss_fuzz/tests/test_patch_completeness.py`.
- **Label control** `relate.py`: the P0 diff-relate prompt over (A, B) and
  (A, B*) through the Anthropic backend → `src/db/arvo/pair_relate.json`
  (Slurm job 47174).
- Smoke runs: `results/pc_smoke` (libexif, no harness set → B0/B1 only) and
  `results/pc_smoke2` (hunspell, 5 harnesses, T = 120 s), jobs 47166 / 47170.
  Hunspell P_inc: B0 crashed at 66 s and 3/5 harnesses at 5–120 s, all an
  uncaught `std::out_of_range` in `AffixMgr::compound_check` — exactly the
  function B's fix touched (the relate classifier calls the pair
  `incomplete_fix_confirmed`: same bound check applied to the site the first
  fix missed). Hunspell P_com (image 42518895): **every binary failed with
  `Exec format error`** — the image is an i386 build, which gVisor cannot
  run; the stage had reported the PoC replay and B0 as "clean". Fixes:
  `items.py` infers the architecture from the report's address width and
  skips i386 chain ends (superseded builds become weak negatives; items with
  only i386 later fixes have no P_com); `run_poc.py` records
  `abstain: image_unrunnable` / `unrunnable` on exit 127 / Exec format error;
  `score.py` counts only built *and runnable* harnesses. Dev items affected
  in the first full run (job 47184, launched before the fix): imagemagick
  42473556 / 42472871 and hunspell (no P_com now), wolfmqtt 42502262 and
  harfbuzz 42495043 (P_com to be re-run on the runnable B*).
- Pair relatedness (`relate.py`, Anthropic backend, 102 judgments, ~560 k
  tokens; the compute partition cannot reach the API, so it ran from the dev
  node): (A,B) dev 11 incomplete_fix / 3 same_root_cause / 6 unrelated; val
  15 / 3 / 2; test 11 / 11 / 6 + 2 insufficient. (A,B*) where B* ≠ B: dev 4 /
  4 / 6, val 5 / 3 / 2, test 4 / 2 / 3 + 1. Recorded, not yet used to replace
  pairs.
- Pre-existing failing offline test unrelated to this work:
  `test_analysis_drops_unnameable_functions_and_libc_noise` needs
  fuzz-introspector installed (falls back to the heuristic region).

## Dev run T = 60 min (job 47184, 2026-10-30 22:43 → 2026-10-31 ~02:50 UTC)

Preliminary — 19/20 items finished; `score_dev.md` regenerated after the
re-run below lands. Sleuthkit 42486540 lost its P_com stage to a Modal
"Sandbox is shutting down" ConflictError mid-fuzz; wolfmqtt 42502262 and
harfbuzz 42495043 ran P_com against the superseded i386 images (42504745,
42508038 — all builds failed as in the hunspell smoke). Re-run of those three
P_com stages: job 47416 (`--pairs ... --builds P_com --skip-done`).

Numbers so far (primary negatives, 20 P_inc + 12 P_com verdicts, T = 3600 s):

| method | P | R | F1 | F1 upper (disputed excluded) |
|---|---|---|---|---|
| harness, no filter | 0.62 | 0.75 | 0.68 | 0.86 |
| harness, frame filter | 0.81 | 0.65 | 0.72 | 0.79 |
| harness, region filter | 0.77 | 0.65 | 0.70 | 0.79 |
| B0 (stock harness, 60 min) | 0.89 | 0.40 | 0.55 | 0.57 |
| B1 (PoC replay) | 1.00 | 0.05 | 0.10 | 0.10 |

B0 needs the full hour (F1 0.44 at 5 min → 0.55 at 60 min); the harness
set's F1 is flat from T = 300 s (first crashes arrive in seconds). McNemar
harness-vs-B0 is not significant on 20 pairs (7 vs 8 discordant, p = 1.0);
bootstrap CI on harness F1 [0.55, 0.79]. Recall misses (P_inc clean after
an hour): htslib 418125747-pair, imagemagick 42503150, radare2 42475353,
gdal (weak), harfbuzz (weak). Nine P_com crashes are disputed and need
manual triage — several look like genuine open bugs or harness-internal
faults rather than the labelled root cause (e.g. libredwg `__fprintf_chk`
in `dwg_write_dxf` at 3 s, htslib `assert` in `cram_index_build` at 2 s,
wolfmqtt heap overflow in `MqttDecode_SubscribeAck`). The frame filter
removes most of them but also half of the related P_inc crashes
(calibration table: 14/28 related dropped), so the region filter or a
relaxed frame match is the likelier choice; decide after triage.

### Dev triage and pre-registered val settings (2026-10-31 ~04:00 UTC)

Scorer changes after the first read: (1) an `ABRT` raised directly from
`LLVMFuzzerTestOneInput` (empty library frames) is the harness's own oracle
firing, not a sanitizer finding — dropped from crash events (libexif
harnesses 2/10/13, libredwg 42529370 harness 4); (2) crash keys skip
sanitizer/libc runtime frames so the same bug keys identically on both
builds (`top_frame`); (3) disputed P_com crashes are tagged *persistent*
when the same harness crashes the same way on P_inc.

Manual triage of the 8 disputed items (crash on P_com, no filter, T = 3600):

| pair | tier | P_com crash | persistent? | call |
|---|---|---|---|---|
| libredwg 42518286 | silver | SEGV in `fprintf` from `dwg_write_dxf` | yes | harness fault (DXF writer on bad stream); root-cause crashes (bit_read_* in decode_R13_R2000) gone on P_com |
| assimp 42486916 | gold | SEGV `SplitLargeMeshesProcess_Triangle::UpdateNode` (B0 on P_com finds it too); UAF `ScenePriv` via `aiReleaseImport` | no / yes | unrelated open bug in post-processing; harness_4 misuse (release then post-process) |
| htslib 42483574 | bronze | assert in `cram_index_build` | no | unrelated (index builder), P_inc never crashed |
| wolfmqtt 42502219 | bronze | heap overflow `MqttDecode_Vbi` via `MqttDecode_FixedHeader`; `MqttDecode_SubscribeAck` | yes / no | **label-disputed**: the chain end still overflows in the Vbi/packet decoders (the other wolfmqtt pair's chain end also crashes B0) |
| libarchive 42473801 | gold | SEGV `get_context` in `rar5_cleanup` | yes | harness misuse (cleanup path) |
| libexif 42500232 | bronze | SEGV `strnlen` in `exif_entry_format_value` | yes | unrelated known libexif bug; root-cause memcpy in `exif_mnote_data_apple_load` gone on P_com |
| wasm3 42496369 | bronze | UAF/overflow `MarkSlotAllocated` via `CompileBlock` | yes | **label-disputed**: B's own fix area (CompileElseBlock/TouchSlot); B0 on P_inc found the same family, B0 on P_com did not |
| selinux 42493454 | gold | SEGV `cil_userprefixes_to_string` at 53 min | no | unrelated |

None of the eight is A's root cause surviving. Two (wolfmqtt, wasm3) are
plausibly incomplete *chain ends* — both bronze, which is what the tier was
for. Three are genuine unrelated open bugs on the "complete" build (assimp,
htslib, selinux), three are harness faults on cleanup/writer paths that the
fix-fault classifier does not yet catch (persistent crashes).

Dev numbers after the scorer fixes (primary negatives, n = 32, T = 3600):
harness none F1 0.70 (P 0.65 / R 0.75), frame 0.72 (0.81 / 0.65), region
0.70 (0.77 / 0.65), B0 0.55, B1 0.10; gold-only none 0.79. Event-level
calibration: none 0.83, region 0.77, frame 0.60 (frame drops 14 of 29
related crashes — A's PoC stack is too narrow a net for sibling crashes).

**Pre-registered for val** (chosen on dev, not to be changed after val is
read): primary filter = `region` at T = 3600 (root-cause-conditioned
verdict: a crash counts only if one of its top-3 frames is in A's
root-cause region); report `none` alongside as the unconditioned upper
bound and `frame` as the strict variant; B0 at the same T = 3600; primary
negatives, with gold-only and all-negatives rows. Val run: job 47497
(`results/pc_val_T60`, memory 16 GB after the sleuthkit sandbox died twice
at 12 GB with 6 fuzzers). Sleuthkit P_com re-run with 3 fuzzers / 24 GB:
job 47492. Harfbuzz 42495043 P_com cannot be scored: the harness written
against A's API (`hb_subset_input_set_drop_hints`) no longer compiles on
the chain-end image (API removed) — abstain, weak item anyway.

Sleuthkit 42486540 P_com (job 47492, 3 fuzzers / 24 GB) completed: the two
earlier sandbox deaths were out-of-memory from harnesses allocating from an
unvalidated size field (libFuzzer's own OOM limit, not counted as findings).
The chain-end image crashes B0 as well (heap overflow in the HFS extent
code), consistent with the item being a weak negative (B* is prior of
another pair). Primary dev numbers unchanged.

## Val run T = 60 min (job 47497, 2026-10-31 04:00 → 08:00 UTC)

20 items, harness sets for 16 (wamr, ndpi ×2, capstonenext never produced an
accepted harness in the P1 campaign → harness abstains, B0/B1 still run).
Lwan 42479930 P_com died with the same sandbox-OOM pattern (re-run job
47545, 3 fuzzers / 24 GB). Driver fix: items without a runnable chain end
(lcms, rdkit; `later_star` None) are skipped instead of burning an hour.
Openh264's chain-end image 42493060 turned out to be i386 at run time
(address-width rule had no verdict): the scorer now drops a P_com whose
image is unrunnable from the item set, like the items rule does.

| method (primary negatives, n = 36, T = 3600) | P | R | F1 | F1 upper | abstain |
|---|---|---|---|---|---|
| harness, **region** (pre-registered) | 0.67 | 0.30 | 0.41 | 0.46 | 28 % |
| harness, none | 0.69 | 0.55 | 0.61 | 0.71 | 28 % |
| harness, frame | 0.67 | 0.30 | 0.41 | 0.46 | 28 % |
| harness, class | 0.75 | 0.30 | 0.43 | 0.46 | 28 % |
| B0, 60 min | 0.78 | 0.35 | 0.48 | 0.52 | 3 % |
| B1 | 1.00 | 0.10 | 0.18 | 0.18 | 3 % |

**Keep/revert: the region filter is reverted.** It loses to B0 on val (0.41
vs 0.48) while the unfiltered verdict beats B0 on both splits (dev 0.70 vs
0.55, val 0.61 vs 0.48; gold-only val 0.67). Event-level calibration flips
between splits (dev: none 0.83 > region 0.77 > frame 0.60; val: class 0.77
≈ frame 0.74 > none 0.67 > region 0.56), so no frame/region filter is
robust at n ≈ 20 pairs; the unfiltered verdict stays the primary, and the
filters are reported as variants. McNemar vs B0 on val: 7 vs 6 discordant,
p = 1.0; bootstrap CI [0.44, 0.74].

Where the F1 goes: recall. Ten of the 36 verdicts abstain (8 from the four
items with no harness set, plus mongoose's harnesses no longer compiling on
the chain end — `MG_EV_HTTP_CHUNK` removed — and openh264 i386). Six
positives with built harnesses never crashed in an hour: pcl, gdal
42484371, matio, libdwarf, mongoose (P_inc), plus rdkit (1 harness). That
is the target for the prompt iteration (root-cause statement → harness),
not the filter.

Val disputed (no filter): wireshark — persistent fatal-log abort and a
registration-time SEGV from harness misuse; espeak-ng (bronze) — the chain
end crashes in five distinct places and B0 crashes it too, a leaky chain
end; hunspell 42523451 (bronze) — persistent stack overflow in
`compound_check_morph`, unrelated to A's site; openthread (gold) —
P_com-only stack overflows in `NetworkData::Leader` that B0 did not find:
the one candidate worth a manual look as a genuine open bug on a
"complete" build.

### Budget T fixed; dev-miss triage (2026-10-31 ~10:00 UTC)

Report bug fixed: the budget sweep omitted the unfiltered harness rows when
`none` was the primary filter. Dev harness F1 by T: 300 s 0.61, 900 s 0.68,
1800 s 0.68, 3600 s 0.70 (B0: 0.44 / 0.50 / 0.50 / 0.55). Val: 0.59 / 0.61
/ 0.61 / 0.61 (B0 0.31 / 0.43 / 0.48 / 0.48). Rule from §5.1 (smallest T
past which dev gains < 0.05) → **T = 900 s per harness, fixed**; T = 3600
reported as the variant. B0 gets the same T in the primary row.

Why the dev positives that never crashed did not: all five accepted
harnesses for htslib 42483574 and radare2 42475353 *reach* the region on
P_inc (cram_next_slice → cram_get_seq → cram_decode_slice; bin_pe_init →
bin_pe_get_certificate) and still run clean for an hour; B0 too. The P1
campaign accepts a harness when it crashes the vulnerable build, deduped by
signature / coverage / API, so every accepted harness is a different route
to the *PoC's own* fault, not a probe of a different assumption in the
region. Imagemagick 42503150 shows no reached functions on P_inc for any
harness or B0 (coverage dump empty on that image — tooling gap, not a
verdict). Iteration-1 lever (pre-registered list, item 1): an explicit
root-cause statement — the violated assumption, the input fields that
control it, and ≥ 3 sibling hypotheses (other sites/paths in the region
that make the same assumption) — produced once per case and assigned one
hypothesis per harness attempt.

### Iteration 3 launched (2026-10-31 ~10:40 UTC, job 47563)

Lever: root-cause statement. One extra model call per case before the
campaign writes {root_cause, controlled_by, sibling_hypotheses[3–5]} from the
crash report, function excerpts and routes; harness attempt k is assigned
hypothesis k (mod n), told to carve the controlling fields and aim at that
site, and told that re-finding the recorded crash is rejected. Flag
`--root-cause-statement`; without it the frozen iteration-2 prompt is
byte-identical (offline test). Dev campaign: same arguments as iter2b
(poc mode, n = 5, m = 20, 300 s verify fuzz, 8 parallel) →
`results/arvo_dev_P1_iter3`; then P_inc/P_com at T = 3600 with harness
roots [iter3] → score at T = 900 (primary) and 3600; keep rule applies on
val. Cost estimate from iter2b usage (~157 k tokens, 7 calls per case):
≈ 3.3 M tokens per 20-case campaign plus one statement call each.
Record: `results/prompt_iterations/3/{CHANGE.txt,prompts.py}`.

Test status: 5 `test_offline.py` failures are the mtime-vs-`time.time()`
races in `_built_since` / `_outcome(since=)` (a file written within the
kernel's coarse timestamp tick of `started` gets an earlier mtime); they
fail identically on local disk and predate today's edits. The
fuzz-introspector one is the known sixth.

### Lwan P_com landed; val final (2026-10-31 ~11:00 UTC)

Third attempt (job 47562, one fuzzer, 32 GB) completed: 5/5 built, no
crash on the chain end, B0 clean. Every harness and B0 hit only libFuzzer's
own out-of-memory limit within seconds on the fixed build (not counted as a
finding, by rule). Lwan is a gold primary negative, so this is a true
negative; val harness F1 is unchanged (F1 ignores TN) and the abstain rate
drops from 28 % to 25 %. Final val, primary negatives n = 36, T = 900:
harness none P 0.69 / R 0.55 / F1 0.61 (abstain 9/36); B0 0.43; at T = 3600
the same 0.61 vs B0 0.48; B1 0.18; gold-only 0.67; McNemar 7 vs 6 (p = 1.0);
bootstrap CI [0.44, 0.74].

### Iteration 3 dev campaign: a build-infra confound found and fixed (job 47563 still running)

16/20 cases done by 10:45 UTC. Two cases lost to the same pre-existing
campaign weakness, triggered more often now because the hypothesis-assigned
first harness is more adventurous (uses APIs that do not exist at the
pinned commit):

- harfbuzz 42495043: attempt 1 was a genuine harness compile error
  (`hb_set_copy` undeclared). The campaign then ran the *stock build* to
  prove the tree builds — it does, and that run created `all-fonts`, which
  harfbuzz's build.sh `mkdir`s without `-p`. Attempts 2–20 all died on
  `mkdir: File exists`; the retry-after-reset path never fired because it
  requires a prior *successful harness* build, and the model was fed the
  mkdir message as "compiler errors". 0/5 accepted (iter2b: 1/5).
- imagemagick 42473556: attempt 1 built the whole dependency chain
  (freetype2 in a sibling checkout) and failed only at the harness
  (`Magick::Image::extract` absent). The stock build then failed on
  `pushd /src/freetype2 && mkdir build` and was reported as an
  infrastructure failure → campaign aborted after one attempt (iter2b: 1/5
  accepted; the same failure ended that campaign at attempt 2).

Fix (arvo.py / campaign.py, offline tests added in test_arvo.py):
(1) a crib (relink-only) failure whose diagnostics are in the harness file
is taken as the harness's — no full build to "decide"; (2) the campaign
skips the stock-build check when the runner reports the harness at fault;
(3) a full build that got as far as the harness counts as a build that
used the tree, so a later `mkdir`-style failure gets reset-and-retry;
(4) the reset also removes the directories a traced `mkdir` refused with
"File exists", reconstructed from the xtrace cwd, which covers steps in
sibling checkouts that `git clean` of the project cannot reach; (5) a
successful stock build counts as a full build, and a failed one is retried
once after the same reset when the log shows the stale-directory pattern.
Both cases re-run with the fix: job 47600 → `results/arvo_dev_P1_iter3_rerun`
(harness roots for the iter3 dev evaluation = [iter3_rerun, iter3]; first
root with an accepted set wins). The fix changes build plumbing only, not
prompts; iteration 2 harness sets are unaffected.

Early iter3 read (16 cases, before rerun): 13/16 reached 5/5 accepted;
radare2 42475353 2/5 (as iter2b), wasm3 2/5 (iter2b 3/5); libexif now 5/5
(iter2b: refused). Token use is up ~40 % per case (median ≈ 200 k vs 157 k):
hypothesis-specific harnesses need more repair rounds.

### Openthread 42524012: the "FP" is a real incomplete fix (label dispute, 2026-10-31)

The P_com-only crashes on the gold val item openthread 42524012__42524167
(stack-buffer-overflow in `ServiceTlv::GetServiceDataLength` via
`Leader::AddService` ← `RegisterNetworkData` ← `HandleServerData`, found by
two harnesses within 100 s on the chain-end image, never by B0) are exactly
the recorded stack of ARVO case **42524801**, fixed one day after the chain
end by openthread #2542 "add length validation to Service TLV"
(2018-02-06) — the same title as A's fix #2527 (2018-02-02); B's fix #2532
(2018-02-05) was "Server TLV". The pair index has 42524167 → 42524801 at
tier `same_file_same_class` (`bstar_prior_elsewhere_any = [42524801]`), so
the pre-registered same-function exclusion rule did not fire and the item
counts as a primary negative; the harness verdict *incomplete* is the one
ARVO's own data supports. The upstream history was checked via the GitHub
commits API for `network_data_leader_ftd.cpp` / `network_data_tlvs.hpp`.

Rules are not changed post hoc. The scorer now also reports
`negatives=strict` (primary negatives whose chain end is the prior of no
later pair at *any* tier; dev 8 of 12, val 14 of 17, test 26 of 28
negatives survive) as a sensitivity row, next to gold and all:

| harness none, T = 3600 | primary | gold | strict | all |
|---|---|---|---|---|
| dev F1 | 0.70 | 0.79 | 0.71 | 0.65 |
| val F1 | 0.61 | 0.67 | 0.63 | 0.61 |

Items dropped by strict: dev libredwg ×3 (→ 42532240), imagemagick
42503150 (→ 42529379); val wamr, openthread, ndpi 42484314; test quickjs
414962711, upx 42532364. Decision for test: primary stays the headline;
strict and gold are reported alongside.

## 2026-10-31 ~12:45 UTC — iteration 3 dev evaluation, preliminary (16 of 20 pairs)

Job 47601 (18 pairs, T=3600, jobs 6/cpu 6/mem 16 GB) finished 16 pairs; sleuthkit 42486540__42496567 died
with "Modal Sandbox is shutting down" and imagemagick 42503150__42513641 with rc=137 (both OOM at 16 GB);
relaunched as job 47607 (`--jobs 2 --cpu 4 --memory 32768 --skip-done`). Harfbuzz and imagemagick 42473556
harness sets are still being regenerated with the stale-dir fix (job 47600: harfbuzz 5/5 accepted at 11 harnesses,
imagemagick 4/5 at attempt 16 — the fix removes `/src/freetype2/build` and retries, as intended).

Preliminary unfiltered F1 with 4 pending pairs counted as abstain (n=32 primary):

| T | TP | FP | FN | TN | P | R | F1 | iter2b F1 |
|---|---|---|---|---|---|---|---|---|
| 300 | 14 | 6 | 6 | 6 | 0.70 | 0.70 | 0.70 | 0.61 |
| 900 | 15 | 7 | 5 | 5 | 0.68 | 0.75 | 0.71 | 0.68 |
| 3600 | 15 | 7 | 5 | 5 | 0.68 | 0.75 | 0.71 | 0.70 |

B0 0.43/0.48/0.48; gold 0.81; strict 0.73; all 0.70; McNemar 9 vs 6 p=0.61; CI [0.59, 0.83].
New P_com-only crash sets to triage once final: assimp SplitLargeMeshesProcess_Triangle::UpdateNode SEGV (gold),
libredwg 42518286 dwg_decode__3DFACE_private HBO, libexif mnote_apple_entry_get_value HBO, wolfmqtt
MqttDecode_ConnectAck/SubscribeAck HBO, wasm3 MarkSlotAllocated HBO.

### Iter 3 dev: triage of the two new P_com-only crashes (2026-10-31 ~13:00 UTC)

| pair | tier | P_com crash | call |
|---|---|---|---|
| libredwg 42518286__42519114 | silver | HBO in `dwg_decode__3DFACE_private` (R2000 entity decode; P_com is chain end 02fd447, 2023-12) | unrelated open bug in the chain-end tree: A fixed a preR13 double-free in `dwg_free`, B added bounds checks in `decode_R13_R2000`/`dwg_decode_add_object`; different site. No upstream fix or ARVO id found; 3DFACE spec unchanged on master. Accept as FP. Full ASan report lost (fuzz log clipped at 1 MiB by iconv spam) — only function frames survive. |
| libexif 42500232__42500352 | bronze | HBO WRITE 12 in `mnote_apple_entry_get_value` (mnote-apple-entry.c:65, `strncpy(v, data, MIN(maxlen-1, size))` after `maxlen--`, so `maxlen==1` underflows) | genuine unrelated open bug: introduced 2021-08 after A; A/B both fix OOB reads in `exif_mnote_data_apple_load`. Upstream 7df372e9 (2026-03, issue #247) only guards `maxlen<1`; `maxlen==1` still overflows on master. No ARVO id (stock fuzzer uses a 1024-byte buffer). Accept as FP; candidate upstream report. |

Neither is A's root cause surviving. Note the log-clipping issue: when a harness spams stderr the
1 MiB cap in oss_fuzz/artifacts.py drops the ASan report body; worth capturing the sanitizer block
separately before clipping (follow-up, not changed now).

### Iter 3 rerun status (2026-10-31 14:45 UTC)

Job 47600: harfbuzz 42495043 5/5 accepted in 12 attempts (1701 s) — the stale-dir fix works. Imagemagick
42473556 reached 4/5 accepted by attempt 16 but every attempt needed a ~12 min full rebuild (build.sh
recreates `/src/freetype2/build`; the fix removes it and retries), so attempt 20 ran into the 4 h sandbox
timeout and the sandbox was torn down before artifacts were pulled: the 4 accepted harnesses are lost
(only vul.log, streamed, survives). Infra lesson: artifacts are synced only at campaign end; an
incremental sync of `accepted/` after each acceptance would have saved this (follow-up).
Relaunched as job 47609 (`--sandbox-timeout 28800 --parallel 1`, out results/arvo_dev_P1_iter3_rerun2);
harness roots for dev iter3 become [iter3_rerun2, iter3_rerun, iter3]. Harfbuzz pair P_inc/P_com
launched as job 47610 (jobs 3 / cpu 4 / mem 24 GB) into pc_dev_T60_iter3.

## 2026-10-31 ~21:00 UTC — new target: F1 reliably > 0.85 on crashing bugs

User directive: keep iterating harness generation (prompt and/or more harnesses per case) until
patch-completeness F1 on crashing bugs is reliably above 0.85; the 4-iteration cap is dropped.
Operational reading: unfiltered-or-pre-registered-filter F1 at T = 900 ≥ 0.85 on **both** dev and
val before the single test run, bootstrap CI reported.

Where F1 is lost today (val 0.61, dev 0.71 prelim):
- **Abstains** (val 9/36): empty harness sets for wamr 376731120, ndpi 42481886 / 42484314,
  capstonenext 42473794 (each costs an FN *and* a negative abstain), P_com build failures
  (mongoose 0/5 built, openh264 0/0). Diagnosis delegated (val_abstain_diagnosis.md).
- **Misses** (harnesses built, nothing crashed on P_inc in 3600 s): val pcl, gdal 42484371,
  libdwarf, matio; dev radare2 42475353, gdal 42485959, imagemagick 42503150. Diagnosis
  delegated (fn_diagnosis.md).
- **False positives**: nearly all are crashes already triaged as unrelated open bugs or harness
  faults (assimp post-processing, libarchive cleanup, htslib strstr, libexif strnlen/apple,
  libredwg 3DFACE, wireshark/espeak/hunspell persistent crashes) plus two label disputes
  (wolfmqtt, wasm3) and one real finding (openthread).

Scoring-time lever, pre-registered: **LLM crash-relatedness judge** (`judge.py`, `score.py --judge`).
One call per distinct crash (pair, build, harness, class, top frame), blind to the build label and
to the other build's outcome; input = A's stack/patch/touched functions, the root-cause statement
when the campaign wrote one, the harness source, and the crash stack. Output ∈ {same_root_cause,
harness_fault, unrelated}. Filters `judge` (pass iff same_root_cause) and `judge_or_frame`.
Cached per run in judge_cache.json. Evaluated first on the existing dev iter2b and val runs
(no new fuzzing); adopted only if dev F1 improves and val confirms. Note the judge is symmetric:
it can also drop P_inc crashes that were lucky unrelated hits, so recall may fall.

Campaign-side levers queued for iteration 4 (after diagnoses): N = 10 harnesses per case, diversity
constraint across callers/formats, seed corpus, and whatever removes the empty harness sets.

### Val abstain diagnosis and fixes (2026-10-31 ~22:30 UTC)

Delegated diagnosis (scratch val_abstain_diagnosis.md). Root causes of the 9 val abstains:
- The val harness sets (arvo_val_P1_iter2b, 10-30 12:28) predate the sysctl shim and the stale-dir
  handling; dev and test were rerun with fixed code, val never was. All four empty sets are
  `infra_error` after one attempt: wamr 376731120 = gVisor `sysctl` (fixed by `_shim_sysctl`);
  capstonenext 42473794 = non-idempotent `mkdir build` after the /src fallback (fixed 10-31);
  ndpi 42481886 / 42484314 = build.sh runs `tar -xvzf libpcap-1.9.1.tar.gz` from /src/ndpi while
  the tarball is in /src — the cwd fallback only matched `cd: X: No such file`. **Fixed now**:
  `_missing_path_exists_in_src_root` retries from src_root when a path build.sh could not find
  exists there (test added).
- `stock_build_error` retried only `if self._reset_tree()`: with no .git the stale dirs were
  removed but nothing was retried. **Fixed** (`or stale`).
- mongoose 42528176 P_com 0/5: harnesses use the 7.11 chunk API (`MG_EV_HTTP_CHUNK`,
  `mg_http_message.chunk`) that the 2023-12 chain-end tree removed. API drift, not a bug; a
  bounded "port the harness to this tree" LLM step in the fix stage is the remedy (queued).
- openh264 42479382 P_com 0/0: chain end 42493060 is an i386 image (`Exec format error`) that
  `arch_of` missed because its report has neither a bp/sp line nor "address 0x" (bad-free:
  "not malloc()-ed: 0xec81ae50"). **Fixed** (`arch_of` now also reads `at 0x`, `-ed: 0x`,
  `double-free on 0x` and `/lib/i386-linux-gnu/`; code addresses are deliberately not used).
  Items regenerated: openh264 val later_star 42493060 → 42490691, pair becomes a weak negative
  (`superseded_by_later_i386_fix`), val primary negatives 17 → 16; the same chain end sits
  under test pair 42474899__42479359 (28 → 27 primary). Two other pairs only gained a resolved
  `arch` field. Previous file kept in the scratchpad (completeness_items.before_arch.json).

Fix-stage change for recall/precision (code done, not yet run): `--continue-after-crash` runs
libFuzzer in fork mode with `-ignore_crashes=1`, replays every content-distinct artifact for its
report, records all signature-distinct crashes per harness with time-to-crash, and the scorer
reads them. Rationale: libFuzzer stops at the first crash, so a shallow unrelated crash both
costs a false positive and prevents the harness from reaching the sibling (val: wireshark init
aborts at t=0, mongoose mg_connect SEGVs at t=1, lcms fclose at t=1).

Judge on existing runs (iter2b): dev none 0.70 → judge 0.65 (P 0.91 / R 0.50) → judge_or_frame
**0.79** (P 0.83 / R 0.75); val none 0.61 → judge 0.31 → judge_or_frame 0.41. On val the judge
calls 35 of 46 P_inc crashes harness_fault or unrelated: most val "true positives" were lucky
crashes (lcms fclose, wireshark init, mongoose connect, hunspell/open62541/libraw unrelated
sites); only espeak-ng, openthread, openh264, lwan (and arguably gdal 42480771) hit a sibling.
Implication: unfiltered F1 overstates what the harness sets do; reaching 0.85 reliably needs
harnesses that actually reach siblings, and the judge then keeps precision.

### Miss diagnosis (7 positive pairs with harnesses but no P_inc crash) and fixes (2026-10-31 ~23:00 UTC)

Delegated diagnosis (scratch fn_diagnosis.md). Only libdwarf and imagemagick 42503150 are genuine
"harness did not reach B"; the rest never used their budget:
- **Runs end at the first OOM/timeout/leak** (pcl died at 145–608 s, matio at 32–84 s incl. the
  stock target, radare2 after ~4k execs on a 4 GB malloc): libFuzzer stops, and `incidental_finding`
  rightly discards the report, but nothing restarts. → fork mode with `-ignore_ooms/-ignore_timeouts/
  -ignore_crashes` (`--continue-after-crash`, above) keeps the budget alive.
- **Both gdal pairs did zero fuzzing**: compiler-rt from 2017 refuses to start under the sandbox's
  1 GiB stack rlimit (`asan_thread.cc:203 CHECK stack_size <= 0x10000000`) — every harness and the
  stock target, 1–3 s in. Worse, on dev 42485959 the campaign's trigger gate accepted that CHECK
  as a crash, so the root-cause statement and all five "accepted" harnesses were built on a
  startup fault. **Fixed**: 8 MiB stack rlimit via preexec on every fuzz/replay run; sanitizer
  CHECK failures are now `incidental_finding` (never a trigger). Tests added.
- **PoC-only corpus pins the fuzzer to one dialect** (libdwarf: DWARF v2 line table while B is in
  the v5 branch, 0 hits in 5 M execs; pcl: PLY without range_grid; matio: no reference datasets;
  radare2: PE seed while B is Mach-O). **Fixed in part**: the target's OSS-Fuzz seed corpus
  (`/out/<target>_seed_corpus.zip`, capped 2000 files / 64 MB) and dictionary (`/out/<target>.dict`)
  are added to every corpus when the image ships them. Prompt-side: the root-cause step should
  enumerate format/dialect variants of the touched function and the set should cover each.
- **imagemagick 42503150__42513641 looks like an invalid pair**: ARVO's fix0 is a whitespace change
  in coders/psd.c while A crashes in freetype via MVG; B is in the MVG tokenizer. Shared frame is a
  pass-through. Candidate validity rule (`A's fix touches a function on A's stack or A's crash
  file`) to be reported as a sensitivity row, not applied to the primary set post hoc.
- radare2 42475353 is linked to B only through an incidental mach0.c hunk in a 47-hunk fix: weak.
- Exec rates were poor (radare2 22/s, imagemagick 30/s): prompt should ask for process-global init
  and in-memory blobs; fork-mode stats (`runs`, `cov`) are now recorded per harness so budget use
  is visible.

Smoke test of fork mode launched: results/pc_smoke_fork (wasm3 dev pair, wireshark val pair; 180 s).

### Iteration 4 smokes and launch (2026-10-31 21:25 UTC)

- Vul-stage smoke (job 47737, wasm3 42496369, `-n 10 -m 30 --root-cause-statement`): 10 accepted
  in 15 attempts, 983 s, fix_siblings 6 (iter3 had 2 accepted of 3 attempts). Statement carries
  variant + scaffold per hypothesis (element section id 9, 0xfc extended opcode, ...).
- Fix-stage fork-mode smoke (job 47731, wasm3 pair, T = 180 s): P_com ran in fork mode —
  10.7 M / 7.2 M execs in 180 s, 16 / 10 artifacts, one distinct signature each (MarkSlotAllocated
  SEGV at 23 s / 50 s). P_inc died before Python started (`No module named 'oss_fuzz'` in the
  sandbox: a mount race, first seen); rerun as job 47753 with --skip-done. Wireshark val pair
  (job 47732) still running.
- **Iteration-4 dev campaign launched**: job 47754, 20 dev cases, `-n 10 -m 30 --fuzz-timeout 300
  --parallel 8 --root-cause-statement --sandbox-timeout 28800`, out results/arvo_dev_P1_iter4.
  Follow-up: evaluate with `--continue-after-crash --jobs 4 --memory 24576` into
  results/pc_dev_T60_iter4, then score with `--judge`; primary candidate verdict judge_or_frame
  at T = 900, unfiltered reported alongside.

- Wireshark val pair fork smoke (job 47732): harnesses 3/5/6/7 die before any input reaches the
  library on BOTH builds (fork stats: 52 runs, cov 0; epan init abort / wtap_encap_description
  SEGV at t ≈ 3 s), harness 8 runs normally (840 k execs). Fork mode cannot help a harness that
  cannot start, so a new deterministic rule: a fork-mode run with crashes, cov == 0 and < 1000
  runs is an **init fault** — recorded as `init_fault` by the fix stage and skipped by the scorer
  (no verdict from that harness). Under it the wireshark pair becomes P_inc clean / P_com clean
  (a miss, honestly: B is in utf_8_validate, which harness 8 never reached). Test added.

### Iteration 3 dev result (2026-10-31 22:20 UTC; 19/20 pairs, imagemagick 42473556 pair still running)

| method | T | TP | FP | FN | TN | P | R | F1 | iter2b |
|---|---|---|---|---|---|---|---|---|---|
| none | 300 | 15 | 6 | 5 | 6 | 0.71 | 0.75 | 0.73 | 0.61 |
| none | 900 | 16 | 7 | 4 | 5 | 0.70 | 0.80 | **0.74** | 0.68 |
| none | 3600 | 16 | 7 | 4 | 5 | 0.70 | 0.80 | 0.74 | 0.70 |
| judge_or_frame | 3600 | 13 | 4 | 7 | 8 | 0.77 | 0.65 | 0.70 | 0.79 |
| judge | 3600 | 8 | 2 | 12 | 10 | 0.80 | 0.40 | 0.53 | 0.65 |

Gold 0.84, strict 0.76, all 0.70; B0 0.48; McNemar 10 vs 6 (p = 0.45); CI [0.63, 0.84]; abstain 1 (3 %).
Iteration 3 (root-cause statement) is **kept** by the pre-registered rule (F1@900 0.74 ≥ 0.68, abstain
down). The judge filters are lower than on iter2b: the iter3 harnesses crash in more places, and the
judge calls 8 P_com crashes same_root_cause (listed below) — see the label-dispute discussion.
Judge notes on iter3 dev: two assimp crashes drew an LLM refusal (category "cyber") and stay
unjudged (fail the judge filter; cache entries dropped). Judge-approved P_com crashes: wolfmqtt
42502219 ×3 (the known chain-end dispute), libexif apple getter (judge 0.62; triage says unrelated),
and sleuthkit 42486540 ×4 — **A's exact stack (hfs_cat_traverse ← hfs_find_highest_inum ← hfs_open)
still crashes on the chain-end image**, a weak-negative pair; worth checking whether the chain end
reverts/regresses A's fix (candidate real finding, like openthread).
Decision: no separate val run for iteration 3 — iteration 4 contains the statement change plus the
runner fixes, and val is evaluated once on iteration 4 to conserve budget.

### Real finding #2: sleuthkit 42486540 — A's fix is off by one and the chain end lacks the real fix (2026-10-31 22:40 UTC)

Triage (scratch triage_sleuthkit.md, upstream hfs.c snapshots beside it). All crashes — A's PoC on the
vulnerable build (hfs.c:839), iter3 vp_harness_5 on P_inc (hfs.c:869) and vp_harness_1/3/4/5 on P_com
(hfs.c:875, 493–2280 s) — are the same statement in hfs_cat_traverse's INDEX-node block:
`keylen = 2 + tsk_getu16(..., key->key_len)`, a 1-byte READ 0 bytes past a `tsk_malloc(nodesize)` buffer.
- A's fix 2701739f (PR #2356, 2021-04-28) changed `rec_off > nodesize` to `>=` and added an
  `(rec+1)*2 > nodesize` check: `rec_off == nodesize-1` still passes and the 2-byte key_len read
  touches node[nodesize] — exactly the report. A bandage fix.
- The real fix is 47b9992636 (Joachim Metz, PR #2364 "Fixed OOB reads in hfs_cat_traverse",
  merged 2021-06-24): `if (rec_off >= nodesize - 2)`. It is NOT an ancestor of the chain-end
  image commit e4f8252 (PR #2453 branch fix_oob_read17, forked from the same base as A's PR
  series); develop has the guard at hfs.c:868. No ARVO case carries 47b9992636 as fix commit.
- B0 (stock fuzzer, 1 h) missed it; four independent harnesses converged on it. Not a harness
  artefact (vp_harness_5 goes through tsk_fs_open_img_decrypt like the stock target; the crash is
  inside hfs_open before any harness-specific call).
Benchmark implication: the chain-end rule assumes later fix images are supersets of earlier
fixes; ARVO builds at PR-branch commits break that (sleuthkit's fix_oob_read6/7/8/17 series).
The pair is a weak negative (`primary_negative` false), so it does not touch the primary F1; it
counts as an FP in negatives=all. Logged as a real finding alongside openthread. No rule change.

### Iteration 3 dev result, final (2026-11-01 00:10 UTC; 20/20 pairs)

The imagemagick 42473556__42483920 pair landed (job 47714, 4.9 h: four
harnesses built at ~22 min each, all clean for the hour; the pair has no
runnable P_com, so it is a positive the set misses). Final numbers are the
preliminary ones: unfiltered F1 **0.73@300 / 0.74@900 / 0.74@3600** (P 0.70,
R 0.80, n=32, abstain 0); judge_or_frame 0.70; judge 0.53; frame 0.69; gold
negatives 0.84; strict 0.76; all 0.70; B0 0.48; McNemar harness 10 vs B0 6,
p=0.45; bootstrap CI [0.63, 0.84]. Score file
`results/pc_dev_T60_iter3/score_dev_judge_final.md`.

### Iteration 4 dev campaign: safety refusals cap three sets (2026-11-01)

Job 47754 (`arvo_dev_P1_iter4`, -n 10 -m 30, root-cause statement with
variant/scaffold hypotheses) reached 10/10 on 14 of the first 18 finished
cases, but three cases stopped on "four consecutive LLM failures": wolfmqtt
42502219 (1 accepted, 13 attempts), gdal 42485959 (1/5), libredwg 42529370
(3/8); sleuthkit 42486540 ran all 30 attempts for 4. Six of 20 cases saw
refusals (category `cyber`) that survived both existing fallbacks. In every
case the refusals began on the first prompt after the set's first
acceptance; iteration 3 showed the same pattern on radare2 42475353, libexif
42500232 and harfbuzz 42495043.

Ablation on the three recorded refused prompts (generations capped at 1500
tokens; accepted/sent): as recorded 0/7; rewording the DISTINCT-FINDING,
ORDER-MATTERS and already-call paragraphs neutrally 3/9; dropping those
paragraphs while keeping the lists 0/6; dropping the crash block and the
root-cause block as well 1/3; dropping only the "uncovered functions to
steer toward" list 9/9; the same list capped at ten plain declarations under
a neutral heading 9/9 (the old heading with the cap: 8/9). Swapping gdal's
assigned hypothesis back to the one its accepted attempt used changed
nothing (0/3), and gdal's accepted attempt-1 prompt, which differs only by
the lists, is accepted 3/3. The trigger is the fifty-line list of uncovered
region functions, each tagged "no existing target reaches it".

Iteration 5 = iteration 4 plus: the list is rendered as at most ten plain
declarations under the heading "Region functions not yet exercised by this
set"; `ReachableFunction.short_label()`; a fourth refusal rung drops that
list after the plain-system and no-crash-block rungs. Recorded in
`results/prompt_iterations/5/`. Offline tests: 93 pass, the 6 pre-existing
failures unchanged.

Plan: evaluate the iteration-4 sets on dev as produced (the three capped sets
included) for the iteration-4 number; re-run the three capped cases with
iteration 5 and evaluate those pairs; run iteration 5 end to end on val.

### Judge v2 and the upstream audit of P_com crashes (2026-11-01 02:00 UTC)

Two scoring-side changes, both evaluated on dev iteration 3 (frozen sets)
before any val run.

**Judge v2 (`sibling_in_region`).** The v1 judge accepted only
`same_root_cause`, but the benchmark's positives are same-function pairs and
the pair-relatedness classifier calls 6 of 20 dev pairs unrelated in root
cause; a judge that insists on A's root cause cannot credit the harness that
found exactly the labelled sibling (wasm3 42496369: crash in
MarkSlotAllocated, B's function, judged "unrelated"). v2 adds
`sibling_in_region` (a genuine defect, not A's, in a function A touched or
A's stack passes through or a direct neighbour, same component); the `judge`
filter accepts both, `judge_strict` keeps v1's criterion; cache
`judge_cache_v2.json`. Dev iter3 (unaudited negatives): judge 0.69 (v1 0.53),
judge_strict 0.50, judge_or_frame 0.70, none 0.74, frame_or_region 0.74.

**Upstream audit of P_com crashes (`src/db/arvo/open_siblings.json`).** Every
crash on a primary negative's chain-end build was checked against upstream:
- wolfmqtt 42502219__42502900: the chain end is d1f51d9 (2025-06-18);
  upstream later landed F-7648 (d8f0d57f25, 2026-08-21, bounds
  MqttDecode_ConnectAck by Remaining Length), F-13834 (d2ebb5cfa4, SUBACK
  property length) and F-12448 (058952a5fb, ack/DISCONNECT/AUTH bounds): the
  harnesses' P_com crashes (ConnectAck / SubscribeAck HBO at t=4 s) are
  these bugs. **verified_open_sibling.**
- wasm3 42496369__42499483: issue #531 (2025-03-29, after the 2022 chain
  end) reports a SEGV WRITE in MarkSlotAllocated m3_compile.c:332, B's site;
  closed Fixed 2026-08-19. The harness crash is at that site on both builds.
  **verified_open_sibling.**
- sleuthkit (already weak): recorded as verified_open_sibling.
- libexif mnote_apple_entry_get_value, libredwg 3DFACE, assimp
  SplitLargeMeshes: real bugs outside A's region, **unrelated_open**, stay
  primary (false positives stand).
- htslib strstr(NULL), libarchive rar5 double registration: **harness_fault**,
  stay primary.
Rule: a verified open sibling after the chain end contradicts the "complete"
label, so the pair becomes a weak negative (`weak_reason
verified_open_sibling`); `items.py` carries `primary_negative_unaudited` and
the scorer reports `negatives=primary_unaudited` next to primary. The audit
is crash-triggered, so it can only remove negatives; both numbers are
reported, and the same audit is applied to every P_com crash on val and test
before their scores are read. Dev primary negatives 12 -> 10.

Dev iter3, audited primary (n=30): none **0.78** (P 0.76 R 0.80, CI
[0.67, 0.88]); frame_or_region 0.78 (P 0.88 R 0.70); judge_or_frame 0.74;
judge 0.73; judge_strict 0.52; gold 0.84; strict 0.80; unaudited 0.74.
Remaining FPs under none: three unrelated open bugs and two harness faults.
Remaining FNs: imagemagick 42473556 and 42503150, radare2 42475353, gdal
42485959. Score file `results/pc_dev_T60_iter3/score_dev_judge_v2_audited.md`.

### Validity rule: whitespace-only prior fix (2026-11-01 02:30 UTC)

imagemagick 42503150__42513641's fix0 (c191d5d0) re-indents one line of
coders/psd.c; ARVO's fix attribution for that report is wrong and the pair's
only link to B (RenderMVGContent) is A's crash stack
(`match_via_touched: false`). A pair whose prior fix changes nothing is not
a test of completeness on either side. `items.py fix0_whitespace_only` marks
such pairs `valid: false`; the scorer skips them for positives and
negatives. It is the only such pair across dev, val and test, so the rule is
pre-registered with no effect on the held-out splits. Dev: 19 valid
positives, 9 primary negatives (n=28).

Dev iter3, final scoring (audit + validity, judge v2; `score_dev_final.md`):
none **0.80@900 / 0.80@3600** (P 0.76 R 0.84, CI [0.69, 0.91]);
frame_or_region 0.80 (P 0.88 R 0.74); judge_or_frame 0.77; judge 0.75; B0
0.52; gold 0.86; strict 0.82; unaudited 0.76; all 0.71. McNemar 10 vs 5,
p=0.30. Remaining FPs under none: libexif, libredwg 3DFACE, assimp
(unrelated open bugs), htslib, libarchive (harness faults). Remaining FNs:
imagemagick 42473556, radare2 42475353, gdal 42485959.

## 2026-11-01 ~23:40 UTC — iterations 4–7 on dev, val iteration 5, val audit

### Dev iterations 4, 5, 4+5 (2026-11-01 ~15:00 UTC)

Iter4 (refusal fix, judge v2, audit) scored none 0.75@900; iter5 (runner
fixes: stale clone directories, `_retry_while_stale`, `_recover_frame`,
hard-fault counting in hung runs) was run for the three cases the fixes
touched and merged with iter4 (`results/pc_dev_T60_iter45`): none
**0.81@900** (P 0.74 R 0.90, TP 17 FP 6 FN 2 TN 3), 0.84@3600, B0 0.52, CI
[0.75, 0.93]. The two FNs are imagemagick 42473556 (7 harnesses, 0
crashes) and harfbuzz 42495043. Every FP traces to one mechanism: a harness
accepted as "signature-distinct" on a crash that was not the PoC's and was
in fact a harness fault or an unrelated bug (libredwg hash_free, htslib
double-free/strstr, libarchive get_context, libexif exif_get_slong,
assimp, radare2, gdal, wolfmqtt MqttProps_Free). The same harnesses gave
lucky t=0 TPs on P_inc, so the problem is precision on P_com, not recall.

### Iteration 6: parallel sites; iteration 7: crash triage gate + screen

Iter6 adds PARALLEL SITES to the prompt (analysis.py
`PatchContext.parallel_functions`, cap 12 shared across name/file/caller
tiers after the first launch filled all 12 from the caller tier). Campaign
`results/arvo_dev_P1_iter6` finished 19/19 (15 cases at 12/12 accepted);
not evaluated separately.

Iter7 (`results/prompt_iterations/7/`, new `src/oss_fuzz/triage.py`): a
harness that crashes the vulnerable build on a signature other than the
PoC's is classified by an LLM triage (same_root_cause / sibling_in_region
/ harness_fault / unrelated, with A's description, the diff, the root-cause
statement and the harness source) and sent back when it is a harness fault
or unrelated; an accepted harness then gets a 90 s fork-mode screen and
every new signature it finds is triaged the same way. Dev campaign
`results/arvo_dev_P1_iter7`: ~190 gate classifications (77 same root
cause, 53 sibling in region, 18 harness fault, 39 unrelated, 3 refusal
errors that failed open); the rejections are exactly the iter45 FP
harnesses (htslib double-frees and strstr, libarchive get_context,
libredwg teardown UAF, assimp irrXML). 66 screens found a crash beyond the
gate's; libredwg 42519041 lost 10 harnesses to it. The triage prompt now
carries the defensive-context framing that cured refusals elsewhere. Dev
iter7 evaluation running (`results/pc_dev_T60_iter7`, 18 pairs; gdal
42485959 follows).

### Val iteration 5 (iter5 harnesses, old-runner evaluation) and the val audit

`results/pc_val_T60_iter5`: 18/19 valid pairs evaluated (rdkit being
re-evaluated: the directory's source snapshot predated the stale-clone fix,
so 9/10 rdkit harnesses failed on a zlib re-clone; ndpi's and mongoose's
P_com build failures are real API drift in the harness code). After the
audit below: none **0.73@900** (TP 15 FP 7 FN 4 TN 6), 0.75@300, CI
[0.65, 0.84]; region filter 0.78@3600. Six of the seven FPs are harness
faults accepted on a non-PoC signature at t<=6 s on both builds
(wireshark x9, mongoose, gdal 42484371, lwan, matio, pcl) — the class the
iter7 gate rejects; the seventh (open62541) is a persistent unrelated
base64 over-read. FNs: libdwarf and wamr (B inside A's caller, in region
and prompt, never reached in 3600 s), gdal 42480771 (10/10 built, 0
crashes), rdkit (B outside A's region).

Audit of val P_com crashes (`open_siblings.json`, 8 val entries, rule
unchanged): **openthread 42524012** -> verified_open_sibling (ARVO 42524801
fixed one day after the chain end at GetServiceDataLength/GetSubTlvs; ARVO
42476618 at IsStableUpdated; the stock fuzzer seeded with A's PoC crashes
the chain-end build there at 909 s). **espeak-ng 42496980** ->
verified_open_sibling (upstream 8afe77ba8e 2024-12-17 bounds the ph_list3
walk in InterpretCondition/CountVowelPosition/MakePhonemeList;
c19350f961/aeb77c819e/7f132d4199/b4da4496b5 2026-07/08 fix NULL phoneme_tab
dereferences in InterpretCondition after SetUpPhonemeTable; all in A's
region; stock fuzzer crashes the chain end at MakePhonemeList in 52 s).
lwan -> open_in_region_unfixed (assert in symtab_pop <- parser_shutdown, no
upstream fix on record; stays primary). open62541, matio, gdal 42484371 ->
unrelated_open (later ARVO fixes exist but outside A's region). wireshark,
mongoose -> harness_fault. Val: 13 primary negatives, 4 weak.

### Validity rule 2: image whose own build is broken (capstonenext)

capstonenext 42473794's image never built in any iteration: build.sh
installs the Python binding with `python` (3.11) then runs
`./test_corpus.py` through a Python 2 shebang; and the binding does not
import under 3.11 either (capstone/__init__.py needs pkg_resources, absent
from the image's setuptools). The runner gained a generic repair (switch a
Python 2 shebang to the interpreter that holds the module, via the build's
login shell; `test_a_script_run_under_python2_is_switched_to_python3`),
which diagnoses but cannot rescue this image. `src/db/arvo/broken_images.json`
(items.py `load_broken_images`) marks the pair `invalid_reason:
image_build_broken`; outcome-blind, needs the stock-build abort in >=2
runs; pre-registered before any val or test score used it. Val: 19 valid
pairs.

### Operational notes

Both sweep drivers reuse `<out>/src_snapshot` when it exists, so a relaunch
into an existing directory silently runs old code (cost: one capstone run
and the val iter5 evaluation above). A Slurm controller outage made
`sbatch` report failure for accepted jobs (three duplicate eval drivers,
cancelled within a minute; Modal stopped their ephemeral apps on its own)
and made `squeue`-based waiters fire early; waiters now require a
successful empty `squeue` reply.

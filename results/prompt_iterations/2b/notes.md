# Iteration 2b — identical prompt, fixed infrastructure — verdict: FREEZE iteration-2 prompt

Prompt: `prompts.py` here, byte-identical to `../2/prompts.py`. What changed
is the pipeline, not the prompt: crib relink chains the harness compile step
(or is retired when the binary SHA-1 does not change), tree reset before a
failed rebuild (guarded by `_harness_at_fault`), `undefined reference to
LLVMFuzzer*` no longer classified as a toolchain failure, and the refusal
fallback chain (plain system message, then also without the crash-report
block) in place of the useless reframe retry. Runs: `arvo_dev_P1_iter2b`,
`arvo_val_P1_iter2b` (jobs 45953 / 45954, 10:30–13:31 UTC).

## Val (the decision set) — `val_compare_1_to_2b.md`, `val_compare_2_to_2b.md`

| metric | iter 1 | iter 2 (crib artefact) | iter 2b |
|---|---|---|---|
| scorable pairs | 14 | 14 | 15 |
| pairs with ≥1 accepted | 13 | 14 | 15 |
| mean accepted / scorable | 3.14 | 4.29 | 4.47 |
| mean attempts | 11.4 | 9.1 | 9.5 |
| strong hits | 3 | 4 | 4 |
| weak hits | 9 | 10 | 10 |
| pairs with a library crash on the fixed build | 8 | 10 | 10 |
| fixed-build fault crashes (discounted) | 11 | 11 | 7 |
| mean tokens / pair | 216k | 168k | 232k |

Decision rule (fixed in the progress log before 2b was read): freeze the
iteration-2 prompt if 2b's val is not worse than iteration 1 on strong hits
and on pairs with ≥1 accepted. 4 ≥ 3 and 15 ≥ 13 → **iteration-2 prompt
frozen**.

Per-pair movement 2 → 2b: lcms 42513797 (the val pair with the crib
artefact) goes from 5 accepted / 5 fixed-build crashes to 4 accepted / 3
crashes with genuinely distinct binaries, still no sibling hit; openh264
42479382 is no longer refused (fallback chain) and accepts 4/10 but hits
nothing; matio 42492483 loses its weak hit (4/20 accepted, 0 fixed-build
crashes). The four strong hits are the same four pairs as in iteration 2
(42496980, 42523451, 42480771, 42479930).

Unscorable val pairs, unchanged across iterations 0–2b: 376731120
(wamr, build fails in the image before any harness: sysctl), 42481886
and 42484314 (ndpi, its libpcap tarball missing in the image), 42473794 (capstonenext,
`mkdir build` exists). These are dataset/image faults; val pairs are not
replaced (only test pairs are, by the pre-registered policy). gdal 42484371
has no `vul.json` in 2b: it ran 17 attempts (14 built-but-no-trigger, 2
compile errors) with 0 accepted until the 3 h sandbox limit killed it
("Modal Sandbox is shutting down"). Counting it as scorable with 0
accepted would give val 15/16 accepted and 4/16 strong, which does not
change the decision.

## Dev — `dev_compare_1_to_2b.md`, `dev_compare_2_to_2b.md`

| metric | iter 1 | iter 2 | iter 2b |
|---|---|---|---|
| scorable | 15 | 19 | 19 |
| pairs with ≥1 accepted | 15 | 18 | 19 |
| mean accepted | 2.33 | 4.74 | 4.26 |
| strong hits | 3 | 8 | 8 |
| weak hits | 11 | 14 | 12 |
| library crash on fixed build | 8 | 13 | 14 |
| mean tokens / pair | 335k | 197k | 170k |

The five dev pairs that had the crib artefact now behave as real campaigns:
wasm3 42496369 goes from 0/20 to 3/5 accepted (2 fixed-build crashes);
imagemagick 42473556 and 42503150, htslib 42483574, selinux 42493454 drop
from a uniform 5 accepted to 1–5 with distinct binaries (selinux gains a
strong hit, imagemagick 42473556 falls to 1/2). libexif 42500232 is still
refused on all four attempts even with the plain system message and no
crash block; radare2 42475353 was refused four times and then accepted 2/6
through the fallback. Attempt buckets dev: accepted 62% (api 28%, signature
23%, coverage 11%), built_no_trigger 11%, repeat_known_path 11%,
compile_error 8%, llm_refused 6%, infra 3%.

## Reading

The crib artefact inflated iteration 2's dev mean-accepted (4.74 → 4.26)
but not its strong-hit count (8 → 8 on dev, 4 → 4 on val); the gains of
iteration 2 over iteration 1 survive on clean infrastructure. Remaining
loss buckets (compile errors on link-heavy projects, harnesses that build
but never trigger on protocol targets, a near-deterministic refusal on
libexif) are not prompt-shaped; no iteration 3.

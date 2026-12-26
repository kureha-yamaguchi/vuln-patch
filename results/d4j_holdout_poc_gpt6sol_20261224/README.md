# PoC-only holdout, gpt-6-sol (run 2026-12-23/24, jobs 77586-77589)

Same 51 holdout patches, budgets (-n 5 -m 30) and edited prompt
(`working_tree.diff`, git 0ca4db28) as `../d4j_holdout_poc_newprompt_20261224`.
One run per arm. `python3 score.py` reproduces the table.

| arm | scored | TP | FN | FP | TN | P | R | F1 | 95% bug-bootstrap |
|---|---|---|---|---|---|---|---|---|---|
| gpt-5.5 (081439, 081537) | 50 | 12 | 2 | 15 | 21 | 0.44 | 0.86 | 0.59 | 0.35-0.79 |
| gpt-6-sol (215320, 214521) | 47 | 11 | 3 | 2 | 31 | 0.85 | 0.79 | 0.81 | 0.67-1.00 |
| gpt-6-sol + --verify_relations (214641, 214750) | 48 | 10 | 4 | 0 | 34 | 1.00 | 0.71 | 0.83 | 0.60-0.95 |

Not scored: Math-58 SOFix (`bad_patch`, all arms); gpt-6-sol: 3 correct
patches with `no_harnesses` (Chart-5 Arja, Lang-43 CapGen, Lang-43 SimFix);
+vr: Chart-5 Arja and Lang-43 Arja lost to the /dev/shm toolchain wipe at job
start (infrastructure, no record). Both are correct patches: F1 is 0.83 if
they pass and 0.77 if both were flagged.
Job 77585 failed at toolchain unpack and was resubmitted as 77589.

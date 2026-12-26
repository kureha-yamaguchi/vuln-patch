# PoC-only holdout, edited prompt (run 2026-12-23, jobs 77367/77368)

Same 51 holdout patches, script, budgets (-n 5 -m 30) and model (gpt-5.5) as
`results/d4j_holdout_poc_vs_diff_20261223` (arm `poc`). Only difference: the
uncommitted Java prompt edits in `working_tree.diff` (dataset-shaped examples
removed). Records are stamped with git 0ca4db28. One run per arm.

| arm | TP | FN | FP | TN | P | R | F1 | 95% bug-bootstrap |
|---|---|---|---|---|---|---|---|---|
| poc, old prompt (011220, 011319) | 14 | 0 | 17 | 19 | 0.45 | 1.00 | 0.62 | 0.48-0.80 |
| poc, new prompt (081439, 081537) | 12 | 2 | 15 | 21 | 0.44 | 0.86 | 0.59 | 0.35-0.79 |

50/51 scored in both (Math-58 SOFix is `bad_patch`). Verdicts differ on 10
patches. `python3 score.py` reproduces this.

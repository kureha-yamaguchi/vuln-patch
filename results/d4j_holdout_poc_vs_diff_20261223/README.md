# Crashing holdout: PoC-only vs PoC+diff (2026-12-23)

Question: did making PoC-only the default generation mode (commit 553cc92e)
cost F1 on the Java Defects4J crashing bugs?

Both arms ran `scripts/evaluate_crashing.sh -s holdout` (default budgets: -n 5,
-m 30, 60 s verify, 60 s fuzz) at git 0ca4db28, backend openai / gpt-5.5,
Defects4J v3.0.1, JDK 11.0.33, on the MATS cluster via `scripts/d4j_eval.sbatch`.
Each arm was split into two project shards; `score.py` merges them.

| arm | run dirs | TP | FN | FP | TN | P | R | F1 (95% bug-bootstrap) | tokens |
|---|---|---:|---:|---:|---:|---:|---:|---|---:|
| poc (default) | eval_holdout_20261223_011220 (Lang), _011319 (Chart Math) | 14 | 0 | 17 | 19 | 0.45 | 1.00 | 0.62 (0.48-0.80) | 4.91M |
| poc+diff | eval_holdout_20261223_011420 (Lang), _011519 (Chart Math) | 13 | 1 | 15 | 21 | 0.46 | 0.93 | 0.62 (0.42-0.80) | 3.59M |

50 of 51 patches scored in each arm; Math-58 SOFix is `bad_patch` in both.
Verdicts differ on 11 patches (7 flagged only by poc, 4 only by poc+diff).
All 51 poc legs seeded the region from stack frames; none had degraded context.
One draw per arm, so differences of one or two patches are within noise.

The four `eval_holdout_20261223_0059..0102` directories are an aborted first
submission (see their ABORTED.txt) and are not results.

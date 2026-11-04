"""Pre-registered dev / val / test split over the ARVO sibling pairs.

    cd src && uv run -m benchmarks.arvo_variant.make_split

Selection (frozen 2026-10-29, before any pipeline result on these pairs):

1. Only ``tier == same_function`` pairs with ``fix_date_order == ok`` (B's fix
   really is later than A's) and both fixes single-commit (multi-sha fixes are
   OSS-Fuzz regression ranges and over-approximate the touched set).
2. One pair per prior case A: prefer a B whose fix touched a function A's
   *fix* touched (``match_via_touched``), then the earliest B by fix date —
   the follow-up closest in time is the likeliest "the first fix was
   incomplete" case.
3. At most ``PER_PROJECT`` pairs per project, so hub functions (blosc_d,
   DecodeFrame2, ...) cannot dominate the sets.
4. Deterministic shuffle (seed below); the first DEV go to dev, the next VAL
   to val, the next TEST to test; the remainder is the ordered reserve.

Replacement policy (also pre-registered): a case whose PoC does not reproduce
in the ARVO image, or whose project build fails before any harness is tried
(``infra_error``), is not a result about the method; it is replaced by the
next reserve pair of the same split and the replacement is logged. No other
reason moves a pair.
"""
from __future__ import annotations

import json
import os
import random
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
PAIRS_INDEX = os.path.join(HERE, "..", "..", "db", "arvo", "pairs", "index.jsonl")
CASES = os.path.join(HERE, "..", "..", "db", "arvo", "cases.jsonl")
OUT = os.path.join(HERE, "..", "..", "db", "arvo", "splits.json")

SEED = 20261029
DEV, VAL, TEST = 20, 20, 30
PER_PROJECT = 3


def main() -> None:
    cases = {}
    with open(CASES) as fh:
        for line in fh:
            c = json.loads(line)
            cases[c["localId"]] = c
    by_prior = defaultdict(list)
    with open(PAIRS_INDEX) as fh:
        for line in fh:
            p = json.loads(line)
            if p["tier"] != "same_function" or p["fix_date_order"] != "ok":
                continue
            a, b = cases.get(p["prior_localId"]), cases.get(p["later_localId"])
            if not a or not b:
                continue
            if a["fix_commit_form"] != "single" or b["fix_commit_form"] != "single":
                continue
            if a["diff_status"] != "ok" or b["diff_status"] != "ok":
                continue
            by_prior[p["prior_localId"]].append(p)

    chosen = []
    for prior, ps in sorted(by_prior.items()):
        ps.sort(key=lambda p: (not p["match_via_touched"], p["fix1_date"],
                               p["later_localId"]))
        chosen.append(ps[0])

    rng = random.Random(SEED)
    rng.shuffle(chosen)
    per_project = defaultdict(int)
    kept = []
    for p in chosen:
        if per_project[p["project"]] >= PER_PROJECT:
            continue
        per_project[p["project"]] += 1
        kept.append(p)

    splits = {"dev": kept[:DEV], "val": kept[DEV:DEV + VAL],
              "test": kept[DEV + VAL:DEV + VAL + TEST],
              "reserve": kept[DEV + VAL + TEST:]}
    rec = {"seed": SEED, "rule": __doc__, "sizes": {k: len(v) for k, v in splits.items()},
           "eligible_priors": len(by_prior), "after_per_project_cap": len(kept),
           "splits": {k: [{"pair": p["pair"], "prior": p["prior_localId"],
                           "later": p["later_localId"], "project": p["project"],
                           "crash_type": p["fix0_crash_type"],
                           "match_via_touched": p["match_via_touched"],
                           "sibling_functions": p["sibling_functions"]}
                          for p in v] for k, v in splits.items()}}
    with open(OUT, "w") as fh:
        json.dump(rec, fh, indent=1)
    print(f"eligible priors {len(by_prior)}, after per-project cap {len(kept)}")
    for k, v in splits.items():
        projs = defaultdict(int)
        for p in v:
            projs[p["project"]] += 1
        print(f"{k:8s} {len(v):3d}  projects={len(projs)}  "
              f"via_touched={sum(p['match_via_touched'] for p in v)}")
    print("wrote", os.path.relpath(OUT))


if __name__ == "__main__":
    main()

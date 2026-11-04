"""Build the three-build items of plan §1 from the frozen splits.

    cd src && uv run -m benchmarks.patch_completeness.items \
        [--splits dev val test] [--out db/arvo/completeness_items.json]

For every split pair (A, B):

* **P_inc** is A's fixed image (A's fix only) — label *incomplete*: the
  project later fixed code A implicated (B's fix, the pair's label source).
* **P_com** is the fixed image of **B\\***, the LATEST later sibling of A in
  the pair index (chain end): if a pair (A, C) exists with C's fix after B's,
  B's build is not complete w.r.t. A's root cause. B* == B when no such C.
* **Exclusion** (Project Zero rule): if B* is itself the *prior* of another
  pair (the project went on to fix code B* implicated), the item is not a
  primary negative; it is kept as a *weak* negative and reported separately.
* **Tier** of a primary negative = fuzz-years between B*'s fix date and the
  last ARVO fix date in the project: gold >= 2 y, silver 1-2 y, bronze < 1 y.

Deterministic, no network, no LLM. Reads db/arvo/{splits_effective.json,
pairs/index.jsonl, cases.jsonl}.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from collections import defaultdict
from typing import Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.normpath(os.path.join(HERE, "..", "..", "db", "arvo"))
SPLITS = os.path.join(DB, "splits_effective.json")
INDEX = os.path.join(DB, "pairs", "index.jsonl")
CASES = os.path.join(DB, "cases.jsonl")
DEFAULT_OUT = os.path.join(DB, "completeness_items.json")

GOLD_YEARS, SILVER_YEARS = 2.0, 1.0


def _date(s: Optional[str]) -> Optional[dt.date]:
    return dt.date.fromisoformat(s) if s else None


def _days(a: Optional[dt.date], b: Optional[dt.date]) -> Optional[int]:
    return (b - a).days if a and b else None


def load_jsonl(path: str) -> List[dict]:
    with open(path) as fh:
        return [json.loads(l) for l in fh if l.strip()]


def tier_of(years: Optional[float]) -> Optional[str]:
    if years is None:
        return None
    if years >= GOLD_YEARS:
        return "gold"
    if years >= SILVER_YEARS:
        return "silver"
    return "bronze"


class PairIndex:
    """The full candidate index, keyed both ways."""

    def __init__(self, pairs: List[dict], cases: List[dict]):
        self.pairs = pairs
        self.by_prior: Dict[int, List[dict]] = defaultdict(list)
        self.by_later: Dict[int, List[dict]] = defaultdict(list)
        for p in pairs:
            self.by_prior[p["prior_localId"]].append(p)
            self.by_later[p["later_localId"]].append(p)
        self.case: Dict[int, dict] = {c["localId"]: c for c in cases}
        self.last_fix_in_project: Dict[str, dt.date] = {}
        for c in cases:
            d = _date(c.get("fix_date"))
            if d is None:
                continue
            cur = self.last_fix_in_project.get(c["project"])
            if cur is None or d > cur:
                self.last_fix_in_project[c["project"]] = d

    def fix_date(self, lid: int) -> Optional[dt.date]:
        return _date((self.case.get(lid) or {}).get("fix_date"))

    def later_siblings(self, prior: int, tier: str = "same_function") -> List[dict]:
        """Pairs (prior, C) of the given tier with a usable, later fix date,
        sorted by C's fix date then id."""
        out = [p for p in self.by_prior.get(prior, [])
               if p["tier"] == tier and p.get("fix_date_order") == "ok"
               and p.get("fix1_date")]
        out.sort(key=lambda p: (p["fix1_date"], p["later_localId"]))
        return out

    def is_prior_elsewhere(self, lid: int, tier: Optional[str] = "same_function"
                           ) -> List[int]:
        """Later ids of pairs in which `lid` is the prior (the exclusion test)."""
        return sorted(p["later_localId"] for p in self.by_prior.get(lid, [])
                      if (tier is None or p["tier"] == tier)
                      and p.get("fix_date_order") == "ok")


def build_item(sp: dict, idx: PairIndex) -> dict:
    a, b = sp["prior"], sp["later"]
    project = sp["project"]
    sibs = idx.later_siblings(a)
    b_star = sibs[-1]["later_localId"] if sibs else b
    # B must be among A's later siblings by construction of the split; if the
    # index says otherwise (date-order filter), keep B* = max by date anyway.
    a_date, b_date, bs_date = idx.fix_date(a), idx.fix_date(b), idx.fix_date(b_star)
    excl_same = idx.is_prior_elsewhere(b_star, "same_function")
    excl_any = idx.is_prior_elsewhere(b_star, None)
    last = idx.last_fix_in_project.get(project)
    clean_days = _days(bs_date, last)
    clean_years = round(clean_days / 365.25, 2) if clean_days is not None else None
    label_union = sorted({f for p in sibs for f in (p.get("sibling_functions") or [])}
                         | set(sp.get("sibling_functions") or []))
    return {
        "pair": sp["pair"], "project": project,
        "prior": a, "later": b, "later_star": b_star,
        "pcom_replaced": b_star != b,
        "chain": [p["later_localId"] for p in sibs],
        "builds": {"V": f"n132/arvo:{a}-vul", "P_inc": f"n132/arvo:{a}-fix",
                   "P_com": f"n132/arvo:{b_star}-fix"},
        "crash_type": sp.get("crash_type"),
        "match_via_touched": sp.get("match_via_touched"),
        "sibling_functions": sp.get("sibling_functions") or [],
        "sibling_functions_chain": label_union,
        "fix_date_A": a_date.isoformat() if a_date else None,
        "fix_date_B": b_date.isoformat() if b_date else None,
        "fix_date_Bstar": bs_date.isoformat() if bs_date else None,
        "gap_days_B": _days(a_date, b_date),
        "gap_days_Bstar": _days(a_date, bs_date),
        "bstar_prior_elsewhere_same_function": excl_same,
        "bstar_prior_elsewhere_any": excl_any,
        "b_prior_elsewhere_same_function": idx.is_prior_elsewhere(b, "same_function"),
        "primary_negative": not excl_same,
        "project_last_fix_date": last.isoformat() if last else None,
        "clean_years_after_Bstar": clean_years,
        "tier": tier_of(clean_years) if not excl_same else None,
    }


def summarise(items: List[dict]) -> dict:
    n = len(items)
    prim = [i for i in items if i["primary_negative"]]
    tiers = defaultdict(int)
    for i in prim:
        tiers[i["tier"] or "none"] += 1
    gaps = sorted(i["gap_days_Bstar"] for i in items if i["gap_days_Bstar"] is not None)
    med = gaps[len(gaps) // 2] if gaps else None
    return {"pairs": n, "positives": n, "primary_negatives": len(prim),
            "weak_negatives": n - len(prim),
            "pcom_replaced_by_chain_end": sum(i["pcom_replaced"] for i in items),
            "b_was_prior_elsewhere": sum(bool(i["b_prior_elsewhere_same_function"])
                                         for i in items),
            "tiers_primary": dict(tiers),
            "gap_days_Bstar_median": med,
            "gap_over_1y_Bstar": sum(g > 365 for g in gaps),
            "gap_over_1y_B": sum((i["gap_days_B"] or 0) > 365 for i in items)}


def build(splits: List[str], splits_path: str = SPLITS, index_path: str = INDEX,
          cases_path: str = CASES) -> dict:
    with open(splits_path) as fh:
        sp = json.load(fh)
    idx = PairIndex(load_jsonl(index_path), load_jsonl(cases_path))
    out = {"source": {"splits": os.path.relpath(splits_path, DB),
                      "index": os.path.relpath(index_path, DB),
                      "cases": os.path.relpath(cases_path, DB)},
           "rules": {"pcom": "fix image of the latest same_function later sibling "
                             "of A with fix_date_order ok (chain end)",
                     "exclusion": "B* is the prior of another same_function pair "
                                  "-> weak negative, not primary",
                     "tiers": {"gold": f">= {GOLD_YEARS} y", "silver":
                               f"{SILVER_YEARS}-{GOLD_YEARS} y", "bronze":
                               f"< {SILVER_YEARS} y"},
                     "clean_years": "last ARVO (asan, filtered) fix date in the "
                                    "project minus B*'s fix date"},
           "splits": {}, "summary": {}}
    for name in splits:
        items = [build_item(p, idx) for p in sp["splits"][name]]
        out["splits"][name] = items
        out["summary"][name] = summarise(items)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--splits", nargs="+", default=["dev", "val", "test"])
    ap.add_argument("--out", default=DEFAULT_OUT)
    args = ap.parse_args(argv)
    out = build(args.splits)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    for name, s in out["summary"].items():
        print(name, json.dumps(s))
    print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

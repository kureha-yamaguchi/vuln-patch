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
import re
import sqlite3
from collections import defaultdict
from typing import Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.normpath(os.path.join(HERE, "..", "..", "db", "arvo"))
SPLITS = os.path.join(DB, "splits_effective.json")
INDEX = os.path.join(DB, "pairs", "index.jsonl")
CASES = os.path.join(DB, "cases.jsonl")
DEFAULT_OUT = os.path.join(DB, "completeness_items.json")
DEFAULT_ARVO_DB = os.path.expanduser("~/data/arvo/arvo.db")
OPEN_SIBLINGS = os.path.join(DB, "open_siblings.json")
BROKEN_IMAGES = os.path.join(DB, "broken_images.json")


PAIRS_DIR = os.path.join(DB, "pairs")


def fix0_whitespace_only(pair: str, pairs_dir: str = PAIRS_DIR) -> Optional[bool]:
    """True when A's recorded fix changes nothing but whitespace.

    ARVO attributes a fix commit per report; for imagemagick 42503150 that
    commit (c191d5d0) re-indents one line of coders/psd.c, so the "fix" the
    positive item is conditioned on fixes nothing and the pair's only link
    to B (RenderMVGContent) is A's crash stack. Such a pair is not a test of
    patch completeness in either direction and is marked invalid; it is the
    only one across dev/val/test (2026-11-01). None when the patch file is
    missing."""
    path = os.path.join(pairs_dir, pair, "fix0.patch")
    if not os.path.isfile(path):
        return None
    add, rem = [], []
    with open(path, errors="replace") as fh:
        for line in fh:
            if line.startswith(("+++", "---")):
                continue
            if line.startswith("+"):
                add.append(re.sub(r"\s+", "", line[1:]))
            elif line.startswith("-"):
                rem.append(re.sub(r"\s+", "", line[1:]))
    return sorted(x for x in add if x) == sorted(x for x in rem if x)


def load_broken_images(path: str = BROKEN_IMAGES) -> Dict[str, dict]:
    """pair -> entry for images whose own build fails in the sandbox before
    the fuzz target exists (see the file's description). Such a pair is
    invalid: no verdict is possible on either build, so it is neither a
    positive nor a negative (capstonenext 42473794, 2026-11-01)."""
    if not os.path.isfile(path):
        return {}
    with open(path) as fh:
        data = json.load(fh)
    return {e["pair"]: e for e in data.get("entries", [])
            if e.get("verdict") == "image_build_broken"}


def load_open_siblings(path: str = OPEN_SIBLINGS) -> Dict[str, dict]:
    """pair -> audit entry for P_com crashes checked against upstream (see
    the file's description). Only ``verified_open_sibling`` changes an
    item: a later upstream fix or report at the crashing site in A's region
    contradicts the chain-end label, so the pair is a weak negative."""
    if not os.path.isfile(path):
        return {}
    with open(path) as fh:
        return {e["pair"]: e for e in json.load(fh).get("entries", [])}

GOLD_YEARS, SILVER_YEARS = 2.0, 1.0

# ARVO has no architecture column, but OSS-Fuzz also builds i386 targets and
# ARVO images of those hold 32-bit binaries, which Modal's gVisor sandbox
# cannot execute ("Exec format error": hunspell 42518895, smoke run
# 2026-10-30). The sanitizer report gives the word size away: stack/heap
# addresses are 8 hex digits on i386 and 12 on x86_64.
_ADDR_RE = re.compile(r"\b(?:bp|sp) 0x([0-9a-f]+)")
_ADDR2_RE = re.compile(r"(?:address|\bat|-ed:|double-free on) 0x([0-9a-f]+)")


_LIBDIR_RE = re.compile(r"/lib/(i386|x86_64)-linux-gnu/")


def arch_of(crash_output: Optional[str]) -> str:
    """Word size from the sanitizer report: a system library path when one
    appears, else the data addresses (bp/sp, "address 0x", "at 0x", a bad
    free's "-ed: 0x"), which ASan pads to 12 hex digits on x86_64. Code
    addresses ("#0 0x4a1b2c in f") are not used: non-PIE x86_64 binaries
    have short ones."""
    co = crash_output or ""
    libs = set(_LIBDIR_RE.findall(co))
    if len(libs) == 1:
        return "i386" if "i386" in libs else "x86_64"
    vals = _ADDR_RE.findall(co) or _ADDR2_RE.findall(co)
    if not vals:
        return "unknown"
    longest = max(len(v) for v in vals)
    return "i386" if longest <= 8 else "x86_64" if longest >= 12 else "unknown"


def load_arch(db_path: str = DEFAULT_ARVO_DB) -> Dict[int, str]:
    if not os.path.isfile(db_path):
        return {}
    con = sqlite3.connect(db_path)
    try:
        return {lid: arch_of(co) for lid, co in
                con.execute("select localId, crash_output from arvo")}
    finally:
        con.close()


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

    def __init__(self, pairs: List[dict], cases: List[dict],
                 arch: Optional[Dict[int, str]] = None):
        self.pairs = pairs
        self.arch: Dict[int, str] = arch or {}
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


def build_item(sp: dict, idx: PairIndex,
               audit: Optional[Dict[str, dict]] = None, broken: Optional[Dict[str, dict]] = None) -> dict:
    a, b = sp["prior"], sp["later"]
    project = sp["project"]
    sibs = idx.later_siblings(a)
    # Chain end = the latest later sibling whose fix image can run in the
    # sandbox (not i386). With none runnable the item has no P_com and is a
    # positive-only item; it is kept and reported as such.
    runnable = [p for p in sibs if idx.arch.get(p["later_localId"]) != "i386"]
    true_end = sibs[-1]["later_localId"] if sibs else b
    if runnable:
        b_star = runnable[-1]["later_localId"]
    elif sibs:
        b_star = None
    else:
        b_star = b if idx.arch.get(b) != "i386" else None
    skipped_i386 = [p["later_localId"] for p in sibs
                    if idx.arch.get(p["later_localId"]) == "i386"]
    # A runnable B* that is NOT the true chain end (a later, i386-only fix of
    # A's code exists) is a superseded build: usable only as a weak negative.
    superseded = b_star is not None and b_star != true_end
    a_date, b_date = idx.fix_date(a), idx.fix_date(b)
    bs_date = idx.fix_date(b_star) if b_star else None
    excl_same = idx.is_prior_elsewhere(b_star, "same_function") if b_star else []
    excl_any = idx.is_prior_elsewhere(b_star, None) if b_star else []
    last = idx.last_fix_in_project.get(project)
    clean_days = _days(bs_date, last)
    clean_years = round(clean_days / 365.25, 2) if clean_days is not None else None
    label_union = sorted({f for p in sibs for f in (p.get("sibling_functions") or [])}
                         | set(sp.get("sibling_functions") or []))
    ws_only = fix0_whitespace_only(sp["pair"])
    invalid_reason = "fix0_whitespace_only" if ws_only else None
    if invalid_reason is None and sp["pair"] in (broken or {}):
        invalid_reason = "image_build_broken"
    entry = (audit or {}).get(sp["pair"])
    verdict = entry.get("verdict") if entry else None
    verified_open = verdict == "verified_open_sibling"
    primary_unaudited = b_star is not None and not excl_same and not superseded
    primary = primary_unaudited and not verified_open
    return {
        "pair": sp["pair"], "project": project,
        "valid": invalid_reason is None,
        "invalid_reason": invalid_reason,
        "prior": a, "later": b, "later_star": b_star,
        "pcom_available": b_star is not None,
        "pcom_replaced": b_star is not None and b_star != b,
        "chain": [p["later_localId"] for p in sibs],
        "chain_end": true_end,
        "chain_skipped_i386": skipped_i386,
        "pcom_superseded_by_i386_fix": superseded,
        "weak_reason": (None if b_star is None else
                        "superseded_by_later_i386_fix" if superseded else
                        "bstar_prior_elsewhere" if excl_same else
                        "verified_open_sibling" if verified_open else None),
        "open_sibling_audit": verdict,
        "arch": {"A": idx.arch.get(a, "unknown"), "B": idx.arch.get(b, "unknown"),
                 "Bstar": idx.arch.get(b_star, "unknown") if b_star else None},
        "builds": {"V": f"n132/arvo:{a}-vul", "P_inc": f"n132/arvo:{a}-fix",
                   "P_com": f"n132/arvo:{b_star}-fix" if b_star else None},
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
        "primary_negative": primary,
        "primary_negative_unaudited": primary_unaudited,
        "project_last_fix_date": last.isoformat() if last else None,
        "clean_years_after_Bstar": clean_years,
        "tier": tier_of(clean_years) if primary else None,
    }


def summarise(items: List[dict]) -> dict:
    n = len(items)
    prim = [i for i in items if i["primary_negative"] and i.get("valid", True)]
    tiers = defaultdict(int)
    for i in prim:
        tiers[i["tier"] or "none"] += 1
    gaps = sorted(i["gap_days_Bstar"] for i in items if i["gap_days_Bstar"] is not None)
    med = gaps[len(gaps) // 2] if gaps else None
    return {"pairs": n, "positives": sum(i.get("valid", True) for i in items),
            "invalid_pairs": [i["pair"] for i in items if not i.get("valid", True)],
            "primary_negatives": len(prim),
            "weak_negatives": sum(1 for i in items if i["pcom_available"]
                                  and not i["primary_negative"]),
            "no_pcom_i386": sum(1 for i in items if not i["pcom_available"]),
            "pcom_superseded_by_i386_fix": sum(1 for i in items
                                               if i["pcom_superseded_by_i386_fix"]),
            "pcom_replaced_by_chain_end": sum(i["pcom_replaced"] for i in items),
            "verified_open_sibling": sum(i.get("weak_reason") == "verified_open_sibling"
                                         for i in items),
            "audited_pcom_crashes": sum(bool(i.get("open_sibling_audit")) for i in items),
            "b_was_prior_elsewhere": sum(bool(i["b_prior_elsewhere_same_function"])
                                         for i in items),
            "tiers_primary": dict(tiers),
            "gap_days_Bstar_median": med,
            "gap_over_1y_Bstar": sum(g > 365 for g in gaps),
            "gap_over_1y_B": sum((i["gap_days_B"] or 0) > 365 for i in items)}


def build(splits: List[str], splits_path: str = SPLITS, index_path: str = INDEX,
          cases_path: str = CASES, arvo_db: str = DEFAULT_ARVO_DB) -> dict:
    with open(splits_path) as fh:
        sp = json.load(fh)
    idx = PairIndex(load_jsonl(index_path), load_jsonl(cases_path), load_arch(arvo_db))
    audit = load_open_siblings()
    broken = load_broken_images()
    out = {"source": {"splits": os.path.relpath(splits_path, DB),
                      "index": os.path.relpath(index_path, DB),
                      "cases": os.path.relpath(cases_path, DB)},
           "rules": {"pcom": "fix image of the latest same_function later sibling "
                             "of A with fix_date_order ok (chain end)",
                     "exclusion": "B* is the prior of another same_function pair "
                                  "-> weak negative, not primary",
                     "arch": "i386 images (8-hex-digit addresses in the report) "
                             "cannot run in the sandbox; the chain end skips them "
                             "and an item with no runnable later fix has no P_com",
                     "tiers": {"gold": f">= {GOLD_YEARS} y", "silver":
                               f"{SILVER_YEARS}-{GOLD_YEARS} y", "bronze":
                               f"< {SILVER_YEARS} y"},
                     "clean_years": "last ARVO (asan, filtered) fix date in the "
                                    "project minus B*'s fix date",
                     "validity": "a pair whose fix0 changes only whitespace is "
                                 "invalid: neither a positive nor a negative; so "
                                 "is a pair whose ARVO image cannot build its own "
                                 "fuzz target in the sandbox (broken_images.json, "
                                 "invalid_reason image_build_broken)",
                     "open_sibling_audit": "a P_com crash matched to an upstream "
                                           "fix/report after the chain end at the "
                                           "crashing site in A's region "
                                           "(open_siblings.json) -> weak negative; "
                                           "primary_negative_unaudited keeps the "
                                           "pre-audit label"},
           "splits": {}, "summary": {}}
    for name in splits:
        items = [build_item(p, idx, audit, broken) for p in sp["splits"][name]]
        out["splits"][name] = items
        out["summary"][name] = summarise(items)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--splits", nargs="+", default=["dev", "val", "test"])
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--arvo-db", default=DEFAULT_ARVO_DB)
    args = ap.parse_args(argv)
    out = build(args.splits, arvo_db=args.arvo_db)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    for name, s in out["summary"].items():
        print(name, json.dumps(s))
    print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

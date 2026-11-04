"""Score pipeline runs and baselines against the pair labels; print the table.

    cd src && uv run -m benchmarks.arvo_variant.report \
        --split dev --run P1=../results/arvo_dev_P1 [--run P2=...] \
        [--baseline vanir=../results/baselines_dev] [--baseline weggli=...] \
        --out ../results/arvo_dev_table.md

Unit of comparison: the FUNCTION. A pair's label is ``sibling_functions`` (the
functions the later fix B touched). A method "hits" the pair when one of the
functions it produced matches a sibling function. Matching is by bare function
name (``path::ns::name`` → ``name``; C++ signatures stripped), project-wide,
because the pipeline's crash stacks carry bare demangled names while the labels
carry paths; this is lenient in both directions equally and is stated in the
table.

Per pair, each method yields a set of functions:

  P*  (pipeline, mode poc / poc+diff / diff)
      weak   = crash-site + covered functions of accepted harnesses on the
               vulnerable build (``vul.json: accepted[].covered``)
      strong = functions on the stack of a LIBRARY crash on the FIXED build
               (``fix.json: harnesses[].reached`` where triggered and the
               crash is not a harness/runtime/empty-input fault, see
               ``oss_fuzz.fixfault``; classified post hoc for old runs).
               A pair whose PoC still crashes the fixed build
               (``poc_crashes_fix``) has no usable fixed build and is not
               scored for the strong metric (``fix_unusable``).
  S0  (static region only) = ``vul.json: region[].name`` of a --region-only run
  V/W (baselines)          = ``<baseline>.json: flagged``

Reported per method: hit rate (pairs hit / pairs scored), mean flagged count
(precision proxy), cost (wall seconds, LLM tokens), and the counts of pairs that
could not be scored (PoC not reproducing, infra error, missing run), which are
NOT folded into the denominator — they are listed so the reader can judge.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from collections import OrderedDict
from typing import Dict, List, Optional, Set

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from oss_fuzz.fixfault import classify as classify_fix_fault  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SPLITS = os.path.join(HERE, "..", "..", "db", "arvo", "splits.json")

_SIG_RE = re.compile(r"\(.*$")


def bare(name: str) -> str:
    """``src/a.cc::ns::Class::method(int)`` -> ``method``."""
    n = name.split("::")[-1] if "::" in name else name
    n = _SIG_RE.sub("", n).strip()
    n = n.split("/")[-1]
    return n.lower()


def bare_set(names) -> Set[str]:
    return {bare(n) for n in (names or []) if n}


def _load_json(path: str) -> Optional[dict]:
    if not os.path.isfile(path):
        return None
    with open(path) as fh:
        return json.load(fh)


def _harness_source(case_dir: str, prior: int, name: str) -> Optional[str]:
    for pat in (f"artifacts/arvo-{prior}/accepted/{name}.*",
                f"artifacts/arvo-{prior}/harnesses/{name}.*"):
        hits = glob.glob(os.path.join(case_dir, pat))
        if hits:
            with open(hits[0], errors="replace") as fh:
                return fh.read()
    return None


def fix_fault(case_dir: str, prior: int, h: dict) -> Optional[str]:
    """The harness entry's recorded fault, or the post-hoc classification."""
    if "fault" in h:
        return h["fault"]
    return classify_fix_fault(h.get("signature"), h.get("artifact"),
                              h.get("reached"),
                              _harness_source(case_dir, prior, h.get("harness") or ""))


def pipeline_sets(run_dir: str, prior: int) -> dict:
    d = os.path.join(run_dir, str(prior))
    vul = _load_json(os.path.join(d, "vul.json"))
    fix = _load_json(os.path.join(d, "fix.json"))
    out = {"present": vul is not None, "status": (vul or {}).get("status"),
           "weak": set(), "strong": set(), "region": set(),
           "accepted": 0, "attempts": 0, "signatures": 0,
           "fix_crashes": 0, "fix_faults": {}, "fix_present": fix is not None,
           "fix_unusable": False, "seconds": 0.0, "tokens": 0}
    if vul is None:
        return out
    out["region"] = bare_set(r.get("name") for r in vul.get("region") or [])
    for a in vul.get("accepted") or []:
        out["weak"] |= bare_set(a.get("covered"))
    out["accepted"] = vul.get("harnesses_accepted") or 0
    out["attempts"] = vul.get("attempts") or 0
    out["signatures"] = len(vul.get("signatures") or [])
    out["seconds"] = float(vul.get("seconds") or 0)
    for m, u in (vul.get("token_usage") or {}).items():
        out["tokens"] += int(u.get("total_tokens") or 0)
    if fix:
        out["seconds"] += float(fix.get("seconds") or 0)
        out["fix_unusable"] = bool(fix.get("poc_crashes_fix"))
        for h in fix.get("harnesses") or []:
            if h.get("triggered") and not h.get("needs_triage"):
                fault = fix_fault(d, prior, h)
                if fault:
                    out["fix_faults"][fault] = out["fix_faults"].get(fault, 0) + 1
                    continue
                out["fix_crashes"] += 1
                out["strong"] |= bare_set(h.get("reached"))
    return out


# Baseline "errors" that are the tool's own verdict, not a failure to run it:
# Vanir ran both signature routes to completion (rc 0) and produced no
# signature for the fix (espeak-ng 42497197, imagemagick 42503150, libavc
# 42523514). A tool that cannot sign the fix flags nothing, which is a miss
# on that pair, not a missing measurement; only a run that did not happen
# (sandbox error, timeout, missing record) leaves the denominator.
_TOOL_VERDICT_ERRORS = ("no signatures generated",)


def blocking_error(error) -> bool:
    """True when a baseline record's error means the pair is unscorable."""
    if not error:
        return False
    return not str(error).startswith(_TOOL_VERDICT_ERRORS)


def baseline_set(run_dir: str, prior: int, name: str) -> dict:
    rec = _load_json(os.path.join(run_dir, str(prior), f"{name}.json"))
    if rec is None:
        return {"present": False, "flagged": set(), "n": 0, "seconds": 0.0,
                "error": None}
    flagged = rec.get("flagged") or []
    return {"present": True, "flagged": bare_set(flagged), "n": len(flagged),
            "seconds": float(rec.get("seconds") or 0),
            "error": rec.get("error")}


def score(split_pairs: List[dict], runs: Dict[str, str],
          baselines: Dict[str, str]) -> dict:
    rows = []
    for p in split_pairs:
        prior = p["prior"]
        label = bare_set(p["sibling_functions"])
        row = {"pair": p["pair"], "project": p["project"], "label": sorted(label)}
        for tag, rd in runs.items():
            s = pipeline_sets(rd, prior)
            scorable = s["present"] and s["status"] not in (
                "poc_did_not_reproduce", "infra_error", "llm_refused", "llm_error") and not str(
                s["status"] or "").startswith("infra")
            # strong needs a usable fixed build; a pair with accepted
            # harnesses but no fix.json (fix stage not run) is not strong-scorable
            strong_scorable = scorable and not s["fix_unusable"] and (
                s["fix_present"] or not s["accepted"])
            row[tag] = {
                "scorable": scorable, "status": s["status"],
                "strong_scorable": strong_scorable,
                "fix_unusable": s["fix_unusable"],
                "fix_faults": s["fix_faults"],
                "hit_weak": bool(s["weak"] & label),
                "hit_strong": bool(s["strong"] & label),
                "hit_region": bool(s["region"] & label),
                "weak_n": len(s["weak"]), "region_n": len(s["region"]),
                "accepted": s["accepted"], "attempts": s["attempts"],
                "fix_crashes": s["fix_crashes"], "seconds": s["seconds"],
                "tokens": s["tokens"],
                "weak_matches": sorted(s["weak"] & label),
                "strong_matches": sorted(s["strong"] & label),
            }
        for tag, rd in baselines.items():
            b = baseline_set(rd, prior, tag)
            row[tag] = {"scorable": b["present"] and not blocking_error(b["error"]),
                        "hit": bool(b["flagged"] & label), "n": b["n"],
                        "seconds": b["seconds"], "error": b["error"],
                        "matches": sorted(b["flagged"] & label)}
        rows.append(row)
    return {"rows": rows}


def _rate(num: int, den: int) -> str:
    return f"{num}/{den} ({100.0 * num / den:.0f}%)" if den else "0/0"


def table(res: dict, runs: Dict[str, str], baselines: Dict[str, str],
          split: str) -> str:
    rows = res["rows"]
    lines = [f"# ARVO variant benchmark — split `{split}` ({len(rows)} pairs)", "",
             "Unit: function (bare-name match, see report.py). "
             "Unscorable pairs are excluded from the denominator and counted "
             "in the last column.", "",
             "| method | hit (strong: library crash on FIXED build in a sibling fn) | "
             "hit (weak: reached on vul build) | hit (static region) | "
             "mean flagged/reached | accepted harnesses (mean) | "
             "pairs with a library crash on FIXED build | fix-build faults "
             "(harness/runtime/empty) | "
             "mean s / pair | mean LLM tokens | unscorable (fix unusable) |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for tag in runs:
        sc = [r[tag] for r in rows if r[tag]["scorable"]]
        ss = [r[tag] for r in rows if r[tag]["strong_scorable"]]
        un = len(rows) - len(sc)
        fu = sum(1 for r in rows if r[tag]["scorable"] and not r[tag]["strong_scorable"])
        n = len(sc)
        faults = {}
        for s in sc:
            for k, v in s["fix_faults"].items():
                faults[k] = faults.get(k, 0) + v
        lines.append(
            f"| {tag} | {_rate(sum(s['hit_strong'] for s in ss), len(ss))} | "
            f"{_rate(sum(s['hit_weak'] for s in sc), n)} | "
            f"{_rate(sum(s['hit_region'] for s in sc), n)} | "
            f"{(sum(s['weak_n'] for s in sc) / n if n else 0):.1f} | "
            f"{(sum(s['accepted'] for s in sc) / n if n else 0):.2f} | "
            f"{_rate(sum(1 for s in ss if s['fix_crashes']), len(ss))} | "
            f"{sum(faults.values())} ({', '.join(f'{k}={v}' for k, v in sorted(faults.items())) or '–'}) | "
            f"{(sum(s['seconds'] for s in sc) / n if n else 0):.0f} | "
            f"{(sum(s['tokens'] for s in sc) / n if n else 0):.0f} | {un} ({fu}) |")
    for tag in baselines:
        sc = [r[tag] for r in rows if r[tag]["scorable"]]
        un = len(rows) - len(sc)
        n = len(sc)
        lines.append(
            f"| {tag} | – | – | {_rate(sum(s['hit'] for s in sc), n)} "
            f"(flagged) | {(sum(s['n'] for s in sc) / n if n else 0):.1f} | – | – | – | "
            f"{(sum(s['seconds'] for s in sc) / n if n else 0):.0f} | – | {un} |")
    lines += ["", "## Per pair", "",
              "| pair | project | " + " | ".join(list(runs) + list(baselines)) + " |",
              "|---|---|" + "---|" * (len(runs) + len(baselines))]
    for r in rows:
        cells = []
        for tag in runs:
            s = r[tag]
            if not s["scorable"]:
                cells.append(f"✗ {s['status'] or 'missing'}")
            else:
                fl = ",".join(f"{k[0]}{v}" for k, v in sorted(s["fix_faults"].items()))
                cells.append(f"{'S' if s['hit_strong'] else ''}"
                             f"{'w' if s['hit_weak'] else ''}"
                             f"{'r' if s['hit_region'] else ''}"
                             f" acc={s['accepted']}/{s['attempts']} "
                             f"fixcr={s['fix_crashes']}"
                             + (f" faults={fl}" if fl else "")
                             + (" FIX-UNUSABLE" if s["fix_unusable"] else ""))
        for tag in baselines:
            b = r[tag]
            cells.append(("HIT " if b["hit"] else "miss ") + f"n={b['n']}"
                         if b["scorable"] else f"✗ {b['error'] or 'missing'}")
        lines.append(f"| {r['pair']} | {r['project']} | " + " | ".join(cells) + " |")
    lines += ["", "Legend: S = strong hit, w = weak hit, r = static-region hit; "
              "acc = accepted/attempts; fixcr = harnesses whose LIBRARY crash "
              "is on the fixed build; faults = fixed-build crashes discounted as "
              "h(arness)/r(untime)/e(mpty input) faults; FIX-UNUSABLE = the PoC "
              "itself still crashes the fixed build (not scored for strong)."]
    return "\n".join(lines) + "\n"


def parse_kv(items: List[str]) -> "OrderedDict[str, str]":
    out: "OrderedDict[str, str]" = OrderedDict()
    for it in items or []:
        k, v = it.split("=", 1)
        out[k] = v
    return out


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--split", required=True, choices=("dev", "val", "test", "reserve"))
    p.add_argument("--splits-file", default=SPLITS)
    p.add_argument("--run", action="append", default=[],
                   help="TAG=results_dir of a modal_app run (repeatable)")
    p.add_argument("--baseline", action="append", default=[],
                   help="NAME=results_dir of a baseline_app run (repeatable)")
    p.add_argument("--out", required=True, help="markdown table path")
    p.add_argument("--json", default=None, help="also write the scored rows")
    args = p.parse_args(argv)
    with open(args.splits_file) as fh:
        split_pairs = json.load(fh)["splits"][args.split]
    runs, baselines = parse_kv(args.run), parse_kv(args.baseline)
    res = score(split_pairs, runs, baselines)
    md = table(res, runs, baselines, args.split)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as fh:
        fh.write(md)
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(res, fh, indent=1, default=sorted)
    print(md.split("## Per pair")[0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

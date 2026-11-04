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
      strong = functions on the stack of a crash on the FIXED build
               (``fix.json: harnesses[].reached`` where triggered)
  S0  (static region only) = ``vul.json: region[].name`` of a --region-only run
  V/W (baselines)          = ``<baseline>.json: flagged``

Reported per method: hit rate (pairs hit / pairs scored), mean flagged count
(precision proxy), cost (wall seconds, LLM tokens), and the counts of pairs that
could not be scored (PoC not reproducing, infra error, missing run), which are
NOT folded into the denominator — they are listed so the reader can judge.
"""
from __future__ import annotations

import argparse
import json
import os
import re
from collections import OrderedDict
from typing import Dict, List, Optional, Set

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


def pipeline_sets(run_dir: str, prior: int) -> dict:
    d = os.path.join(run_dir, str(prior))
    vul = _load_json(os.path.join(d, "vul.json"))
    fix = _load_json(os.path.join(d, "fix.json"))
    out = {"present": vul is not None, "status": (vul or {}).get("status"),
           "weak": set(), "strong": set(), "region": set(),
           "accepted": 0, "attempts": 0, "signatures": 0,
           "fix_crashes": 0, "seconds": 0.0, "tokens": 0}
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
        for h in fix.get("harnesses") or []:
            if h.get("triggered") and not h.get("needs_triage"):
                out["fix_crashes"] += 1
                out["strong"] |= bare_set(h.get("reached"))
    return out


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
            row[tag] = {
                "scorable": scorable, "status": s["status"],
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
            row[tag] = {"scorable": b["present"] and not b["error"],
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
             "| method | hit (strong: crash on FIXED build in a sibling fn) | "
             "hit (weak: reached on vul build) | hit (static region) | "
             "mean flagged/reached | accepted harnesses (mean) | "
             "mean s / pair | mean LLM tokens | unscorable |",
             "|---|---|---|---|---|---|---|---|---|"]
    for tag in runs:
        sc = [r[tag] for r in rows if r[tag]["scorable"]]
        un = len(rows) - len(sc)
        n = len(sc)
        lines.append(
            f"| {tag} | {_rate(sum(s['hit_strong'] for s in sc), n)} | "
            f"{_rate(sum(s['hit_weak'] for s in sc), n)} | "
            f"{_rate(sum(s['hit_region'] for s in sc), n)} | "
            f"{(sum(s['weak_n'] for s in sc) / n if n else 0):.1f} | "
            f"{(sum(s['accepted'] for s in sc) / n if n else 0):.2f} | "
            f"{(sum(s['seconds'] for s in sc) / n if n else 0):.0f} | "
            f"{(sum(s['tokens'] for s in sc) / n if n else 0):.0f} | {un} |")
    for tag in baselines:
        sc = [r[tag] for r in rows if r[tag]["scorable"]]
        un = len(rows) - len(sc)
        n = len(sc)
        lines.append(
            f"| {tag} | – | – | {_rate(sum(s['hit'] for s in sc), n)} "
            f"(flagged) | {(sum(s['n'] for s in sc) / n if n else 0):.1f} | – | "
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
                cells.append(f"{'S' if s['hit_strong'] else ''}"
                             f"{'w' if s['hit_weak'] else ''}"
                             f"{'r' if s['hit_region'] else ''}"
                             f" acc={s['accepted']}/{s['attempts']} "
                             f"fixcr={s['fix_crashes']}" or "–")
        for tag in baselines:
            b = r[tag]
            cells.append(("HIT " if b["hit"] else "miss ") + f"n={b['n']}"
                         if b["scorable"] else f"✗ {b['error'] or 'missing'}")
        lines.append(f"| {r['pair']} | {r['project']} | " + " | ".join(cells) + " |")
    lines += ["", "Legend: S = strong hit, w = weak hit, r = static-region hit; "
              "acc = accepted/attempts; fixcr = harnesses that crashed the "
              "fixed build."]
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

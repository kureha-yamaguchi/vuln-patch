"""Compare two prompt iterations on the same split, pair by pair.

    cd src && uv run -m benchmarks.arvo_variant.compare_iter \
        ../results/tables/val_iter0.json ../results/tables/val_iter1.json \
        [--tag P1] [--out ../results/prompt_iterations/1/val_compare.md]

Inputs are ``report.py --json`` files. Prints, for the pipeline tag, the
acceptance rate (pairs with ≥1 accepted harness), mean accepted harnesses,
strong / weak hit rates, pairs with a library crash on the fixed build, LLM
tokens, and the unscorable count, for both iterations, plus a per-pair diff.
The keep/reject rule (plan §3.3b) is applied to the val split only: keep the
new prompt if val does not get worse on the primary metric (strong hits) and
is not worse on acceptance; this script prints the verdict inputs, not the
verdict, so that the decision stays visible in the progress log.
"""
from __future__ import annotations

import argparse
import json


def summarise(rows, tag):
    sc = [r[tag] for r in rows if r[tag]["scorable"]]
    ss = [r[tag] for r in rows if r[tag].get("strong_scorable")]
    n = len(sc)
    return {"pairs": len(rows), "scorable": n, "strong_scorable": len(ss),
            "accept_pairs": sum(1 for s in sc if s["accepted"]),
            "mean_accepted": sum(s["accepted"] for s in sc) / n if n else 0,
            "mean_attempts": sum(s["attempts"] for s in sc) / n if n else 0,
            "strong": sum(1 for s in ss if s["hit_strong"]),
            "weak": sum(1 for s in sc if s["hit_weak"]),
            "lib_fix_crash_pairs": sum(1 for s in ss if s["fix_crashes"]),
            "fault_crashes": sum(sum(s["fix_faults"].values()) for s in sc),
            "mean_tokens": sum(s["tokens"] for s in sc) / n if n else 0,
            "unscorable": {r[tag]["status"] or "missing" for r in rows if not r[tag]["scorable"]}}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("before")
    p.add_argument("after")
    p.add_argument("--tag", default="P1")
    p.add_argument("--out", default=None)
    args = p.parse_args(argv)
    with open(args.before) as fh:
        b = json.load(fh)["rows"]
    with open(args.after) as fh:
        a = json.load(fh)["rows"]
    sb, sa = summarise(b, args.tag), summarise(a, args.tag)
    lines = [f"# {args.tag}: {args.before} → {args.after}", "",
             "| metric | before | after |", "|---|---|---|"]
    for k in ("pairs", "scorable", "strong_scorable", "accept_pairs", "mean_accepted",
              "mean_attempts", "strong", "weak", "lib_fix_crash_pairs", "fault_crashes",
              "mean_tokens"):
        fb, fa = sb[k], sa[k]
        f = (lambda v: f"{v:.2f}") if isinstance(fb, float) else str
        lines.append(f"| {k} | {f(fb)} | {f(fa)} |")
    lines.append(f"| unscorable statuses | {len(sb['unscorable'])} | {len(sa['unscorable'])} |")
    lines += ["", "## per pair", "", "| pair | before | after |", "|---|---|---|"]
    bi = {r["pair"]: r for r in b}
    for r in a:
        rb = bi.get(r["pair"])

        def cell(x):
            if x is None:
                return "–"
            s = x[args.tag]
            if not s["scorable"]:
                return f"✗ {s['status'] or 'missing'}"
            return (f"{'S' if s['hit_strong'] else ''}{'w' if s['hit_weak'] else ''}"
                    f" acc={s['accepted']}/{s['attempts']} fixcr={s['fix_crashes']}")
        lines.append(f"| {r['pair']} | {cell(rb)} | {cell(r)} |")
    md = "\n".join(lines) + "\n"
    print(md)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

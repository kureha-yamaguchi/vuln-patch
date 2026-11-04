"""Paired comparison of two methods' per-pair hit indicators (McNemar, exact).

    cd src && uv run -m benchmarks.arvo_variant.stats ../results/tables/test.json \
        --compare P1:strong S0poc:region --compare P1:strong vanir:hit \
        [--out ../results/tables/test_stats.md]

Input is the ``--json`` file written by ``report.py``. A method:metric names a
per-pair boolean; pipeline metrics are strong / weak / region, baseline
metric is hit. Pairs that are unscorable for either side are dropped from
that comparison (reported as n). The exact McNemar test uses the two
discordant counts b (A hit, B miss) and c (A miss, B hit) and a two-sided
binomial p-value, which is the right small-sample test at n≈30. Each rate
also gets a 95% Wilson interval. This is the pre-registered primary analysis
(plan §4b): one primary comparison, the rest are secondary and marked so.
"""
from __future__ import annotations

import argparse
import json
import math
from typing import List, Optional, Tuple


def wilson(k: int, n: int, z: float = 1.959964) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, centre - half), min(1.0, centre + half))


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact p for discordant counts b, c (binomial, p=0.5)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(0, k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def indicator(row: dict, spec: str) -> Optional[bool]:
    """None when the pair is unscorable for this method/metric."""
    tag, metric = spec.split(":", 1)
    r = row.get(tag)
    if r is None:
        return None
    if metric == "hit":                      # baseline
        return bool(r["hit"]) if r.get("scorable") else None
    if metric == "strong":
        return bool(r["hit_strong"]) if r.get("strong_scorable") else None
    if metric in ("weak", "region"):
        return bool(r[f"hit_{metric}"]) if r.get("scorable") else None
    raise SystemExit(f"unknown metric {metric!r}")


def compare(rows: List[dict], a: str, b: str) -> dict:
    both = [(indicator(r, a), indicator(r, b)) for r in rows]
    both = [(x, y) for x, y in both if x is not None and y is not None]
    n = len(both)
    ka = sum(1 for x, _ in both if x)
    kb = sum(1 for _, y in both if y)
    disc_b = sum(1 for x, y in both if x and not y)
    disc_c = sum(1 for x, y in both if y and not x)
    return {"a": a, "b": b, "n": n, "a_hits": ka, "b_hits": kb,
            "a_ci": wilson(ka, n), "b_ci": wilson(kb, n),
            "a_only": disc_b, "b_only": disc_c, "both": sum(1 for x, y in both if x and y),
            "neither": sum(1 for x, y in both if not x and not y),
            "p_mcnemar_exact": mcnemar_exact(disc_b, disc_c)}


def fmt(c: dict, primary: bool) -> str:
    def rate(k, n, ci):
        return f"{k}/{n} ({100 * k / n:.0f}%, 95% CI {100 * ci[0]:.0f}–{100 * ci[1]:.0f}%)" if n else "0/0"
    return (f"| {'**primary**' if primary else 'secondary'} | {c['a']} | {c['b']} | {c['n']} | "
            f"{rate(c['a_hits'], c['n'], c['a_ci'])} | {rate(c['b_hits'], c['n'], c['b_ci'])} | "
            f"{c['a_only']} / {c['b_only']} | {c['p_mcnemar_exact']:.3f} |")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("scored_json")
    p.add_argument("--compare", nargs=2, action="append", metavar=("A", "B"),
                   required=True, help="method:metric pairs; the first is primary")
    p.add_argument("--out", default=None)
    args = p.parse_args(argv)
    with open(args.scored_json) as fh:
        rows = json.load(fh)["rows"]
    lines = [f"# paired comparisons ({len(rows)} pairs in split)", "",
             "| role | A | B | n (scorable for both) | A hit rate | B hit rate | "
             "A-only / B-only (discordant) | McNemar exact p (two-sided) |",
             "|---|---|---|---|---|---|---|---|"]
    results = []
    for i, (a, b) in enumerate(args.compare):
        c = compare(rows, a, b)
        results.append(c)
        lines.append(fmt(c, i == 0))
    lines += ["", "Metrics: strong = library crash on the FIXED build whose stack "
              "contains a sibling function; weak = sibling function reached by an "
              "accepted harness on the vulnerable build; region = sibling function "
              "in the static root-cause region; hit = sibling function flagged by "
              "the baseline. Only pairs scorable for both methods enter a row."]
    md = "\n".join(lines) + "\n"
    print(md)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(md)
        with open(args.out.rsplit(".", 1)[0] + ".json", "w") as fh:
            json.dump(results, fh, indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

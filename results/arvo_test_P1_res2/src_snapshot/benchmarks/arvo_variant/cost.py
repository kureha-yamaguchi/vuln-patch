"""LLM cost and refusal summary of one or more pipeline runs.

    cd src && uv run -m benchmarks.arvo_variant.cost P1=../results/arvo_test_P1 P2=../results/arvo_test_P2

Reads every case's ``vul.json`` (``token_usage`` per model, ``seconds``,
``llm_refusals``, ``llm_refusal_retries``, ``status``) and prints a markdown
table: pairs, scorable pairs, prompt / completion tokens (total and per
scorable pair), USD at the list price, wall seconds per pair, refused
attempts, refusal retries, pairs lost to refusals. Prices are per million
tokens and are the only numbers here not read from the run; the Claude
Opus 5.5 figures are the list price on 2026-10-30 ($4 input, $20 output,
cache reads $0.20 — Anthropic model page). Unknown models are priced at 0
and flagged.
"""
from __future__ import annotations

import json
import os
import sys

PRICES = {  # USD per 1M tokens: (input, output, cached input)
    "claude-opus-5-5": (4.0, 20.0, 0.20),
}
UNSCORABLE = ("poc_did_not_reproduce", "infra_error", "llm_refused", "llm_error")


def summarise(run_dir: str) -> dict:
    out = {"pairs": 0, "scorable": 0, "prompt": 0, "cached": 0, "completion": 0,
           "usd": 0.0, "seconds": 0.0, "refused": 0, "retries": 0, "lost": 0,
           "models": set(), "unpriced": set()}
    for d in sorted(os.listdir(run_dir)):
        vj = os.path.join(run_dir, d, "vul.json")
        if not d.isdigit() or not os.path.isfile(vj):
            continue
        with open(vj) as fh:
            v = json.load(fh)
        out["pairs"] += 1
        st = v.get("status")
        if st and st not in UNSCORABLE and not str(st).startswith("infra"):
            out["scorable"] += 1
        if st == "llm_refused":
            out["lost"] += 1
        out["seconds"] += float(v.get("seconds") or 0)
        out["refused"] += int(v.get("llm_refusals") or 0)
        out["retries"] += int(v.get("llm_refusal_retries") or 0)
        for model, u in (v.get("token_usage") or {}).items():
            out["models"].add(model)
            p = int(u.get("prompt_tokens") or 0)
            c = int(u.get("cached_prompt_tokens") or 0)
            o = int(u.get("completion_tokens") or 0)
            out["prompt"] += p
            out["cached"] += c
            out["completion"] += o
            if model in PRICES:
                pi, po, pc = PRICES[model]
                out["usd"] += ((p - c) * pi + c * pc + o * po) / 1e6
            else:
                out["unpriced"].add(model)
    return out


def main(argv=None) -> int:
    argv = argv or sys.argv[1:]
    if not argv:
        print(__doc__)
        return 2
    rows = []
    for spec in argv:
        tag, path = spec.split("=", 1) if "=" in spec else (os.path.basename(spec), spec)
        rows.append((tag, summarise(path)))
    lines = ["| arm | pairs | scorable | prompt tokens | completion tokens | USD total | USD / scorable pair | wall s / pair | refused attempts | refusal retries | pairs lost to refusals | model |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for tag, s in rows:
        n = s["scorable"] or 1
        models = ", ".join(sorted(s["models"])) + (
            f" (unpriced: {', '.join(sorted(s['unpriced']))})" if s["unpriced"] else "")
        lines.append(f"| {tag} | {s['pairs']} | {s['scorable']} | {s['prompt']:,} | "
                     f"{s['completion']:,} | {s['usd']:.2f} | {s['usd'] / n:.2f} | "
                     f"{s['seconds'] / max(s['pairs'], 1):.0f} | {s['refused']} | "
                     f"{s['retries']} | {s['lost']} | {models} |")
    lines.append("")
    lines.append("Prices: Claude Opus 5.5 list price on 2026-10-30, USD 4 / 20 per million input / output tokens, cached input 0.20; tokens are what the API reported per call (`token_usage`).")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Step-4 label control for the ARVO pairs: the Project Zero diff-relate
classifier (same system prompt and categories) over (A, B) and (A, B*).

    cd src && uv run -m benchmarks.patch_completeness.relate \
        [--splits dev val test] [--out db/arvo/pair_relate.json] [--model ...]

Reads both fix diffs from ``~/data/arvo/diffs/<id>.diff``, truncates each
side as the P0 verifier does, and asks the configured backend (Anthropic
via ``llm.HarnessGenerator``; the P0 module itself is OpenAI-only) for
``diff_kind`` in {incomplete_fix_confirmed, same_root_cause_confirmed,
one_extends_other, unrelated, insufficient_data}. Results are cached per
(prior, later) in the output file, so re-runs only ask about new pairs.
The verdict is recorded alongside the items, never used to drop a pair
silently: plan §1 says rejected pairs are replaced from the reserve under
the existing policy, which is a separate, logged step.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Dict, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, SRC)

import config  # noqa: E402,F401  (.env)
from db.project_zero.discover.diff_relate import (  # noqa: E402
    DIFF_SYSTEM_PROMPT, truncate_patch)

ITEMS = os.path.join(SRC, "db", "arvo", "completeness_items.json")
DEFAULT_OUT = os.path.join(SRC, "db", "arvo", "pair_relate.json")
DIFFS = os.path.expanduser("~/data/arvo/diffs")
KINDS = ("incomplete_fix_confirmed", "same_root_cause_confirmed",
         "one_extends_other", "unrelated", "insufficient_data")


def _diff(lid: int) -> str:
    p = os.path.join(DIFFS, f"{lid}.diff")
    with open(p, errors="replace") as fh:
        return fh.read()


def _files(diff: str):
    return sorted({m.group(1) for m in re.finditer(r"^\+\+\+ b/(\S+)", diff, re.M)})


def user_prompt(item: dict, prior: int, later: int) -> str:
    dp, dl = _diff(prior), _diff(later)
    ctx = (f"CONTEXT: OSS-Fuzz project {item['project']}. The prior bug "
           f"(ARVO {prior}) crashed with '{item.get('crash_type')}'; the later "
           f"bug (ARVO {later}) was found afterwards and its fix touched "
           f"function(s) the prior bug implicated: "
           f"{', '.join(item.get('sibling_functions', [])[:8]) or 'n/a'}.")
    parts = [ctx, "",
             f"LATER BUG: ARVO {later}",
             f"  files touched: {', '.join(_files(dl)[:20])}", "",
             f"PRIOR BUG: ARVO {prior}",
             f"  files touched: {', '.join(_files(dp)[:20])}", "",
             "--- LATER PATCH (unified diff, possibly truncated) ---",
             truncate_patch(dl), "",
             "--- PRIOR PATCH (unified diff, possibly truncated) ---",
             truncate_patch(dp), "",
             "Judge the code-level relationship per the system prompt rules. "
             "Return ONLY a JSON object with keys diff_related (bool), diff_kind "
             f"(one of {list(KINDS)}), confidence (0-1), shared_files (list), "
             "cited_change (short quote), reasoning (1-3 sentences)."]
    return "\n".join(parts)


def parse_json(text: str) -> Optional[dict]:
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        d = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    if d.get("diff_kind") not in KINDS:
        return None
    return d


def judge(gen, item: dict, prior: int, later: int) -> dict:
    msgs = [{"role": "system", "content": DIFF_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt(item, prior, later)}]
    t0 = time.time()
    try:
        text = gen.generate(msgs)
    except Exception as exc:
        return {"prior": prior, "later": later, "error": f"{type(exc).__name__}: {exc}"[:500]}
    d = parse_json(text) or {"diff_kind": "insufficient_data", "diff_related": False,
                             "confidence": 0.0, "reasoning": "unparseable: " + text[:300]}
    d.update({"prior": prior, "later": later, "model": getattr(gen, "model", None),
              "seconds": round(time.time() - t0, 1)})
    return d


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--items", default=ITEMS)
    ap.add_argument("--splits", nargs="+", default=["dev", "val", "test"])
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--model", default=None)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args(argv)
    from llm import HarnessGenerator
    kw = {"temperature": 0.0}
    if args.model:
        kw["model"] = args.model
    gen = HarnessGenerator(**kw)
    with open(args.items) as fh:
        items = json.load(fh)["splits"]
    out: Dict[str, dict] = {}
    if os.path.isfile(args.out):
        with open(args.out) as fh:
            out = json.load(fh).get("judgments", {})
    todo = []
    for split in args.splits:
        for it in items[split]:
            todo.append((it, it["prior"], it["later"]))
            if it["later_star"] != it["later"]:
                todo.append((it, it["prior"], it["later_star"]))
    todo = [t for t in todo if f"{t[1]}__{t[2]}" not in out
            or "error" in out[f"{t[1]}__{t[2]}"]]
    if args.limit:
        todo = todo[:args.limit]
    print(f"{len(todo)} judgment(s) to make, {len(out)} cached")

    def save():
        with open(args.out, "w") as fh:
            json.dump({"system_prompt": "db/project_zero/discover/diff_relate.py:"
                       "DIFF_SYSTEM_PROMPT", "judgments": out}, fh, indent=1)

    # The compute partition has no route to the LLM API (job 47174: every
    # call APIConnectionError), so this runs on the dev node: I/O-bound,
    # a few workers, saved after every judgment.
    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(judge, gen, it, p, l): (it, p, l) for it, p, l in todo}
        for n, fut in enumerate(cf.as_completed(futs), 1):
            it, p, l = futs[fut]
            d = fut.result()
            out[f"{p}__{l}"] = d
            print(f"[{n}/{len(todo)}] {it['project']} {p}__{l}: {d.get('diff_kind')} "
                  f"({d.get('confidence')}) {d.get('error') or ''}", flush=True)
            save()
    # summary per split
    for split in args.splits:
        counts: Dict[str, int] = {}
        for it in items[split]:
            k = (out.get(f"{it['prior']}__{it['later']}") or {}).get("diff_kind", "n/a")
            counts[k] = counts.get(k, 0) + 1
        print(split, "(A,B):", json.dumps(counts))
        if any(it["later_star"] != it["later"] for it in items[split]):
            counts = {}
            for it in items[split]:
                if it["later_star"] != it["later"]:
                    k = (out.get(f"{it['prior']}__{it['later_star']}") or {}).get("diff_kind", "n/a")
                    counts[k] = counts.get(k, 0) + 1
            print(split, "(A,B*):", json.dumps(counts))
    try:
        import llm
        print("token usage:", json.dumps(llm.token_usage()))
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

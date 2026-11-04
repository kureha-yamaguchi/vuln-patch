"""Apply the pre-registered replacement policy to the frozen split.

    cd src && uv run -m benchmarks.arvo_variant.effective_split \
        --screen ../results/arvo_devval_S0_poc [--screen ...] \
        --splits dev val [test] --out db/arvo/splits_effective.json

Policy (make_split.py docstring): a pair whose prior case's PoC does not
reproduce in the ARVO image, or whose image/build fails before any harness is
tried, is replaced by the next reserve pair; the replacement is logged. The
screen is the ``--region-only`` run (no LLM), whose ``vul.json`` says
``poc_reproduced`` and ``status``. A reserve pair that has not been screened
yet is listed under ``needs_screen`` so the caller can run it; re-running this
script after that screen converges.
"""
from __future__ import annotations

import argparse
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SPLITS = os.path.join(HERE, "..", "..", "db", "arvo", "splits.json")

BAD_STATUSES = ("poc_did_not_reproduce", "sandbox_error", "infra_error")


def screen_status(screen_dirs, prior: int):
    """'ok' | 'bad:<status>' | None (not screened)."""
    for d in screen_dirs:
        p = os.path.join(d, str(prior), "vul.json")
        if os.path.isfile(p):
            with open(p) as fh:
                v = json.load(fh)
            st = v.get("status") or ""
            if not (v.get("poc_reproduced") and not st.startswith("infra")
                    and st not in BAD_STATUSES):
                return f"bad:{st or 'unknown'}"
            # a --fix-screen run also replays the PoC on the fixed build: a
            # pair whose "fixed" build still crashes on it has no usable
            # fixed build (runtime fault or mislabelled fix) and is replaced
            fp = os.path.join(d, str(prior), "fix.json")
            if os.path.isfile(fp):
                with open(fp) as fh:
                    f = json.load(fh)
                fst = f.get("status") or ""
                if fst.startswith("infra"):
                    return f"bad:fix_{fst}"
                if f.get("poc_crashes_fix"):
                    return "bad:poc_crashes_fixed_build"
            return "ok"
        # the driver's results.jsonl also records sandbox errors (no vul.json)
        rl = os.path.join(d, "results.jsonl")
        if os.path.isfile(rl):
            with open(rl) as fh:
                for line in fh:
                    r = json.loads(line)
                    if r.get("local_id") == prior and \
                            r.get("vul", {}).get("status") == "sandbox_error":
                        return "bad:sandbox_error"
    return None


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--screen", action="append", required=True,
                   help="results dir of a --region-only run (repeatable; "
                        "earlier dirs win)")
    p.add_argument("--splits", nargs="+", default=["dev", "val"])
    p.add_argument("--splits-file", default=SPLITS)
    p.add_argument("--out", required=True)
    p.add_argument("--base", default=None,
                   help="an earlier splits_effective.json: its replacement "
                        "assignments are kept (so re-screening never reshuffles "
                        "a split that already ran) and only newly bad pairs "
                        "draw from the still-unused reserve; splits not listed "
                        "in --splits are copied from it unchanged")
    p.add_argument("--fresh", action="store_true",
                   help="with --base: recompute the listed splits from the frozen "
                        "list (a split nothing has run on yet), still never "
                        "touching reserve pairs the base assigned elsewhere")
    args = p.parse_args(argv)
    with open(args.splits_file) as fh:
        frozen = json.load(fh)
    reserve = list(frozen["splits"]["reserve"])
    used_reserve = set()
    out = {"source": os.path.relpath(args.splits_file), "screens": args.screen,
           "splits": {}, "replacements": [], "needs_screen": []}
    base = None
    if args.base:
        with open(args.base) as fh:
            base = json.load(fh)
        out["base"] = os.path.relpath(args.base)
        out["replacements"] = [r for r in (base.get("replacements") or [])
                               if not (args.fresh and r.get("split") in args.splits)]
        for bname, bpairs in base["splits"].items():
            if bname in args.splits and args.fresh:
                continue
            for bp in bpairs:
                if "replaced" in bp:
                    used_reserve.add(bp["prior"])
            if bname not in args.splits:
                out["splits"][bname] = bpairs
        for r in out["replacements"]:
            used_reserve.add(r.get("reserve_skipped") or r.get("dropped"))
    for name in args.splits:
        kept = []
        start = (base["splits"][name] if base and name in base["splits"]
                 and not args.fresh else frozen["splits"][name])
        for pair in start:
            st = screen_status(args.screen, pair["prior"])
            if st is None:
                out["needs_screen"].append({"split": name, "prior": pair["prior"]})
                kept.append(pair)
                continue
            if st == "ok":
                kept.append(pair)
                continue
            # replace from the reserve, in order, skipping bad/used ones
            repl = None
            for r in reserve:
                if r["prior"] in used_reserve:
                    continue
                rst = screen_status(args.screen, r["prior"])
                if rst is None:
                    out["needs_screen"].append({"split": name, "prior": r["prior"],
                                                "replacing": pair["prior"]})
                    used_reserve.add(r["prior"])
                    repl = r
                    break
                if rst == "ok":
                    used_reserve.add(r["prior"])
                    repl = r
                    break
                used_reserve.add(r["prior"])  # bad reserve: consumed, logged
                out["replacements"].append({"split": name, "reserve_skipped": r["prior"],
                                            "why": rst})
            out["replacements"].append({"split": name, "dropped": pair["prior"],
                                        "why": st,
                                        "replacement": repl["prior"] if repl else None})
            if repl:
                kept.append(dict(repl, replaced=pair.get("replaced", pair["prior"])))
        out["splits"][name] = kept
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    for name in args.splits:
        print(f"{name}: {len(out['splits'][name])} pairs")
    print(f"replacements: {len([r for r in out['replacements'] if 'dropped' in r])}, "
          f"needs_screen: {len(out['needs_screen'])}")
    if out["needs_screen"]:
        print("screen these priors next:",
              " ".join(str(x["prior"]) for x in out["needs_screen"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

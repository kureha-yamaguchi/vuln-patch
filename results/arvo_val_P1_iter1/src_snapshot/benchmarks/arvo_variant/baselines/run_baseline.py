"""In-container entry point: run one baseline on one ARVO case.

    python3 -m benchmarks.arvo_variant.baselines.run_baseline \
        --baseline vanir|weggli --case-json /vp_in/case.json \
        --diff-file /vp_in/fix.diff --tree /arvo/src/<project> \
        --out-json /vp_out/vanir.json [--artifacts-dir DIR] [--log FILE]

Writes ``{local_id, baseline, flagged: [path::function], raw, seconds, error}``.
Never raises for baseline failures: the error (with traceback) goes into the
JSON so the driver can record it.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback

from .common import Log


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--baseline", choices=("vanir", "weggli"), required=True)
    p.add_argument("--case-json", required=True)
    p.add_argument("--diff-file", default=None)
    p.add_argument("--tree", default=None, help="default /src/<project>")
    p.add_argument("--out-json", required=True)
    p.add_argument("--artifacts-dir", default=None)
    p.add_argument("--workdir", default=None, help="scratch dir (default next to out-json)")
    p.add_argument("--log", default=None)
    p.add_argument("--vanir-route", choices=("auto", "github", "local"), default="auto")
    args = p.parse_args(argv)

    with open(args.case_json) as fh:
        case = json.load(fh)
    diff_text = ""
    if args.diff_file and os.path.isfile(args.diff_file):
        with open(args.diff_file, encoding="utf-8", errors="replace") as fh:
            diff_text = fh.read()
    tree = args.tree or f"/src/{case['project']}"
    out_dir = os.path.dirname(os.path.abspath(args.out_json))
    os.makedirs(out_dir, exist_ok=True)
    workdir = args.workdir or os.path.join(out_dir, f"{args.baseline}_work")
    artifacts = args.artifacts_dir or os.path.join(out_dir, f"{args.baseline}_artifacts")
    log = Log(args.log)
    log(f"{args.baseline}: case {case['local_id']} {case.get('project')} tree={tree} "
        f"diff={len(diff_text)} chars")

    rec = {"local_id": case["local_id"], "project": case.get("project"),
           "baseline": args.baseline, "tree": tree, "diff_chars": len(diff_text),
           "flagged": [], "raw": {}, "seconds": None, "error": None}
    t0 = time.time()
    try:
        if not os.path.isdir(tree):
            raise FileNotFoundError(f"tree not found: {tree}")
        if args.baseline == "vanir":
            from .vanir import run_vanir
            res = run_vanir(case, diff_text, tree, workdir, log, route=args.vanir_route)
        else:
            from .weggli import run_weggli
            res = run_weggli(case, diff_text, tree, workdir, log, artifacts_dir=artifacts)
        rec["flagged"] = sorted(set(res.get("flagged") or []))
        rec["raw"] = res.get("raw") or {}
        rec["error"] = res.get("error")
    except Exception as exc:  # noqa: BLE001
        rec["error"] = f"{type(exc).__name__}: {exc}"
        rec["traceback"] = traceback.format_exc()
        log(f"{args.baseline}: FAILED {rec['error']}\n{rec['traceback']}")
    rec["seconds"] = round(time.time() - t0, 1)
    with open(args.out_json, "w") as fh:
        json.dump(rec, fh, indent=1, default=str)
    log(f"{args.baseline}: done in {rec['seconds']}s, {len(rec['flagged'])} flagged, "
        f"error={rec['error']!r}")
    for f in rec["flagged"]:
        log(f"  flagged {f}")
    return 0 if rec["error"] is None else 2


if __name__ == "__main__":
    sys.exit(main())

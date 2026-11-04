"""Where a prior case's accepted harness set lives on disk.

A harness set is the ``accepted/`` directory a ``run_poc --stage vul`` run
wrote (``<root>/<prior>/artifacts/arvo-<prior>/accepted/*.c*``) together
with that run's ``vul.json`` (region, PoC frames, crash type: what the
same-root-cause filter in ``score.py`` needs). Roots are searched in the
order given; the first with at least one accepted harness wins.

Default roots per split = the frozen-prompt runs of 2026-10-30:
dev ``arvo_dev_P1_iter2b``, val ``arvo_val_P1_iter2b``, test ``arvo_test_P1``
(the reruns were folded into it).
"""
from __future__ import annotations

import glob
import json
import os
from typing import Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.normpath(os.path.join(HERE, "..", "..", "..", "results"))
# Frozen-prompt run first; earlier iterations only as a fallback for the
# priors the frozen run refused or never accepted (dev libexif 42500232 ->
# iter0b; val gdal 42484371 -> iter1). The driver records which root each
# item's set came from (``harness_set`` in results.jsonl).
DEFAULT_ROOTS = {"dev": ["arvo_dev_P1_iter2b", "arvo_dev_P1_iter2", "arvo_dev_P1_iter1",
                         "arvo_dev_P1_iter0b"],
                 "val": ["arvo_val_P1_iter2b", "arvo_val_P1_iter2", "arvo_val_P1_iter1",
                         "arvo_val_P1_iter0"],
                 "test": ["arvo_test_P1"]}
HARNESS_EXTS = (".c", ".cc", ".cpp", ".cxx")


def default_roots(split: str) -> List[str]:
    return [os.path.join(RESULTS, r) for r in DEFAULT_ROOTS.get(split, [])]


def resolve(prior: int, roots: List[str]) -> Optional[dict]:
    """{'dir', 'vul', 'files': {name: bytes}, 'n'} or None when no root has
    an accepted harness for this prior (then only B0/B1 can run)."""
    for root in roots:
        case_dir = os.path.join(root, str(prior))
        acc = os.path.join(case_dir, "artifacts", f"arvo-{prior}", "accepted")
        files = sorted(f for f in glob.glob(os.path.join(acc, "*"))
                       if f.endswith(HARNESS_EXTS))
        if not files:
            continue
        vul_path = os.path.join(case_dir, "vul.json")
        vul = None
        if os.path.isfile(vul_path):
            with open(vul_path) as fh:
                vul = json.load(fh)
        data: Dict[str, bytes] = {}
        for f in files:
            with open(f, "rb") as fh:
                data[os.path.basename(f)] = fh.read()
        return {"dir": case_dir, "vul": vul, "vul_path": vul_path,
                "files": data, "n": len(data)}
    return None

"""Run a prior case's harness set, plus the B0/B1 baselines, on P_inc and
P_com (plan §1-§3), one Modal Sandbox per build.

    cd src && uv run --with modal python -m benchmarks.patch_completeness.modal_app \
        --split dev --fuzz-timeout 3600 --b0-seconds 3600 --out ../results/pc_dev_T60

For every item of ``db/arvo/completeness_items.json`` (``items.py``):

  P_inc  Sandbox on ``n132/arvo:<A>-fix`` (A's fix only). Uploads A's accepted
         harnesses, runs ``oss_fuzz.run_poc --stage fix`` with ``--b0-seconds``
         (stock target, PoC-seeded) and exports A's PoC (``/tmp/poc``).
  P_com  Sandbox on ``n132/arvo:<B*>-fix`` (the chain-end sibling's fix).
         Same harnesses, same command, A's PoC uploaded and passed as
         ``--poc``. The case record is still A's (A's fuzz target).

No LLM call is made: the harnesses already exist (``harness_sets.py``), so
the only spend is Sandbox CPU. Results: ``<out>/<pair>/{P_inc,P_com}.json``,
logs, ``artifacts/``, ``poc``; one summary line per item in
``<out>/results.jsonl``. ``score.py`` turns them into verdicts and F1.
Driver is light (waits on the network): run it through
``sbatch scripts/modal_job.sbatch benchmarks.patch_completeness.modal_app ...``.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import json
import os
import sys
import time
from typing import List, Optional

import modal

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, SRC)

from benchmarks.arvo_variant import modal_app as base  # noqa: E402
from benchmarks.patch_completeness import harness_sets  # noqa: E402

ITEMS = os.path.join(SRC, "db", "arvo", "completeness_items.json")
app = modal.App("vp-patch-completeness")


def _tail(path: str, n: int = 40) -> str:
    try:
        with open(path, errors="replace") as fh:
            return "".join(fh.readlines()[-n:])
    except OSError:
        return ""


def run_stage(case: dict, image_id: int, label: str, cmd: List[str],
              upload: dict, out_dir: str, *, cpu: float, memory: int,
              timeout: int, secret: modal.Secret) -> dict:
    """One Sandbox on ``n132/arvo:<image_id>-fix``; returns <label>.json."""
    log_path = os.path.join(out_dir, f"{label}.log")
    with open(log_path, "w") as fh:
        fh.write(f"# {case['project']} A={case['local_id']} image={image_id}-fix "
                 f"{label}: {' '.join(cmd)}\n")
    try:
        img = base.case_image(image_id, "fix")
        sb = modal.Sandbox.create(app=app, image=img, cpu=cpu, memory=memory,
                                  timeout=timeout, secrets=[secret],
                                  workdir="/vp/src")
    except Exception as exc:
        return {"local_id": case["local_id"], "build_label": label,
                "image_id": image_id, "status": "sandbox_error",
                "error": f"{type(exc).__name__}: {exc}"[:2000]}
    try:
        base._upload(sb, {"case.json": json.dumps(case).encode()} | upload, "/vp_in")
        p = sb.exec("bash", "-lc", " ".join(cmd))
        rc = base._stream(p, log_path)
        base._download_dir(sb, "/vp_out", out_dir)
        res_path = os.path.join(out_dir, f"{label}.json")
        if os.path.isfile(res_path):
            with open(res_path) as fh:
                rec = json.load(fh)
        else:
            rec = {"local_id": case["local_id"], "build_label": label,
                   "image_id": image_id,
                   "status": f"no results json (rc={rc})",
                   "log_tail": _tail(log_path)}
        rec["rc"] = rc
        return rec
    finally:
        try:
            sb.terminate()
        except Exception:
            pass


def fetch_poc(case: dict, secret: modal.Secret, timeout: int = 900) -> Optional[bytes]:
    """A's PoC bytes, read from A's fix image (used when P_inc did not run)."""
    try:
        sb = modal.Sandbox.create(app=app, image=base.case_image(case["local_id"], "fix"),
                                  cpu=1, memory=1024, timeout=timeout,
                                  secrets=[secret])
    except Exception as exc:
        print(f"  fetch_poc: sandbox error {type(exc).__name__}: {exc}")
        return None
    try:
        p = sb.exec("bash", "-lc", "base64 -w0 /tmp/poc")
        text = p.stdout.read()
        p.wait()
        return base64.b64decode(text.strip()) if text.strip() else None
    finally:
        try:
            sb.terminate()
        except Exception:
            pass


def _harness_summary(rec: dict) -> dict:
    hs = []
    for h in rec.get("harnesses") or []:
        hs.append({k: h.get(k) for k in (
            "harness", "built", "abstain", "triggered", "signature", "fault",
            "needs_triage", "elapsed", "poc_through_harness_crashes")})
    b0 = rec.get("b0") or {}
    return {"status": rec.get("status"), "rc": rec.get("rc"),
            "image_id": rec.get("image_id"), "fix_commit": rec.get("fix_commit"),
            "stock_target_present": rec.get("stock_target_present"),
            "poc_crashes_fix": rec.get("poc_crashes_fix"),
            "n_harnesses": len(hs), "n_built": rec.get("n_built"),
            "n_library_crashes": len(rec.get("siblings") or []),
            "b0": {k: b0.get(k) for k in ("triggered", "signature", "fault",
                                          "elapsed", "abstain")},
            "harnesses": hs, "seconds": rec.get("seconds"),
            "error": rec.get("error")}


def run_item(item: dict, args, secret) -> dict:
    a, pair = item["prior"], item["pair"]
    out_dir = os.path.join(args.out, pair)
    os.makedirs(out_dir, exist_ok=True)
    t0 = time.time()
    case = base.load_case(args.db, a)
    hs = harness_sets.resolve(a, args.harness_roots)
    files = hs["files"] if hs else {}
    summary = {"pair": pair, "project": item["project"], "prior": a,
               "later": item["later"], "later_star": item["later_star"],
               "primary_negative": item["primary_negative"], "tier": item["tier"],
               "harness_set": (os.path.relpath(hs["dir"], args.out) if hs else None),
               "n_harnesses": len(files), "builds": {}}
    common = ["python3", "-m", "oss_fuzz.run_poc", "--case-json", "/vp_in/case.json",
              "--stage", "fix", "--artifacts-dir", "/vp_out/artifacts",
              "--compile-timeout", str(args.compile_timeout),
              "--harness-dir", "/vp_in/harnesses",
              "--fuzz-timeout", str(args.fuzz_timeout),
              "--b0-seconds", str(args.b0_seconds), "--jobs", str(args.jobs)]
    if args.continue_after_crash:
        common.append("--continue-after-crash")
    poc_bytes: Optional[bytes] = None
    poc_local = os.path.join(out_dir, "poc")
    if os.path.isfile(poc_local):
        with open(poc_local, "rb") as fh:
            poc_bytes = fh.read()
    for label in args.builds:
        res_path = os.path.join(out_dir, f"{label}.json")
        if args.skip_done and os.path.isfile(res_path):
            with open(res_path) as fh:
                rec = json.load(fh)
            summary["builds"][label] = _harness_summary(rec) | {"skipped": True}
            continue
        image_id = a if label == "P_inc" else item["later_star"]
        if image_id is None or (label == "P_com" and not item.get("pcom_available", True)):
            summary["builds"][label] = {"status": "no_pcom",
                                        "error": "item has no runnable chain-end image"}
            continue
        cmd = common + ["--build-label", label, "--image-id", str(image_id),
                        "--results-json", f"/vp_out/{label}.json"]
        upload = {f"harnesses/{k}": v for k, v in files.items()}
        if label == "P_inc":
            cmd += ["--export-poc", "/vp_out/poc"]
        else:
            if poc_bytes is None:
                poc_bytes = fetch_poc(case, secret)
                if poc_bytes:
                    with open(poc_local, "wb") as fh:
                        fh.write(poc_bytes)
            if poc_bytes is None:
                summary["builds"][label] = {"status": "no_poc",
                                            "error": "could not obtain A's PoC"}
                continue
            upload["poc"] = poc_bytes
            cmd += ["--poc", "/vp_in/poc"]
        rec = run_stage(case, image_id, label, cmd, upload, out_dir,
                        cpu=args.cpu, memory=args.memory,
                        timeout=args.sandbox_timeout, secret=secret)
        if label == "P_inc" and os.path.isfile(poc_local):
            with open(poc_local, "rb") as fh:
                poc_bytes = fh.read()
        summary["builds"][label] = _harness_summary(rec)
    summary["wall_seconds"] = time.time() - t0
    with open(os.path.join(args.out, "results.jsonl"), "a") as fh:
        fh.write(json.dumps(summary, default=str) + "\n")
    return summary


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--items", default=ITEMS)
    p.add_argument("--split", required=True, choices=("dev", "val", "test"))
    p.add_argument("--pairs", nargs="*", default=None,
                   help="restrict to these pair ids (A__B)")
    p.add_argument("--harness-roots", nargs="*", default=None,
                   help="result dirs holding <prior>/artifacts/.../accepted "
                        "(default: the split's frozen-prompt run)")
    p.add_argument("--builds", nargs="+", default=["P_inc", "P_com"],
                   choices=("P_inc", "P_com"))
    p.add_argument("--db", default=base.DEFAULT_DB)
    p.add_argument("--fuzz-timeout", type=int, default=3600,
                   help="seconds per harness on each patched build")
    p.add_argument("--b0-seconds", type=int, default=3600,
                   help="seconds for the stock target (B0); 0 = skip")
    p.add_argument("--jobs", type=int, default=6, help="concurrent fuzz runs per sandbox")
    p.add_argument("--continue-after-crash", action="store_true",
                   help="fork-mode fuzzing that records every distinct crash "
                        "instead of stopping at the first")
    p.add_argument("--compile-timeout", type=int, default=3600)
    p.add_argument("--sandbox-timeout", type=int, default=5 * 3600)
    p.add_argument("--cpu", type=float, default=6)
    p.add_argument("--memory", type=int, default=12288)
    p.add_argument("--parallel", type=int, default=5, help="items in flight")
    p.add_argument("--skip-done", action="store_true",
                   help="reuse <pair>/<build>.json when present")
    p.add_argument("--out", required=True)
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    import config  # noqa: F401  loads .env (Modal profile/env)
    with open(args.items) as fh:
        items = json.load(fh)["splits"][args.split]
    if args.pairs:
        want = set(args.pairs)
        items = [i for i in items if i["pair"] in want]
    if not args.harness_roots:
        args.harness_roots = harness_sets.default_roots(args.split)
    args.harness_roots = [os.path.abspath(r) for r in args.harness_roots]
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "args.json"), "w") as fh:
        json.dump(vars(args), fh, indent=1)
    print("source snapshot:", base.snapshot_src(args.out))
    secret = modal.Secret.from_dict({"PYTHONUNBUFFERED": "1"})
    n_hs = sum(1 for i in items if harness_sets.resolve(i["prior"], args.harness_roots))
    print(f"{len(items)} item(s) in {args.split}, harness sets for {n_hs}, "
          f"builds={args.builds}, T={args.fuzz_timeout}s, B0={args.b0_seconds}s, "
          f"parallel={args.parallel}")
    failures = 0
    with app.run(), cf.ThreadPoolExecutor(max_workers=args.parallel) as ex:
        futs = {ex.submit(run_item, it, args, secret): it for it in items}
        for fut in cf.as_completed(futs):
            it = futs[fut]
            try:
                s = fut.result()
                parts = []
                for lbl, b in s["builds"].items():
                    parts.append(f"{lbl}: {b.get('status')} built={b.get('n_built')}"
                                 f"/{b.get('n_harnesses')} crashes={b.get('n_library_crashes')}"
                                 f" b0={(b.get('b0') or {}).get('triggered')}")
                print(f"[{s['pair']} {s['project']}] " + " | ".join(parts)
                      + f" ({s['wall_seconds']:.0f}s)")
            except Exception as exc:
                failures += 1
                print(f"[{it['pair']} {it['project']}] DRIVER ERROR: "
                      f"{type(exc).__name__}: {exc}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

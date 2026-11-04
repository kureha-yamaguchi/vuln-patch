"""Run the static baselines (Vanir, weggli) for ARVO cases on Modal.

    cd src && uv run --with modal python -m benchmarks.arvo_variant.baselines.baseline_app \
        --cases 42487096 42535583 --baseline vanir weggli --out results/baselines_<ts>

    # one case, both baselines, end to end:
    cd src && uv run --with modal python -m benchmarks.arvo_variant.baselines.baseline_app \
        --self-test --out results/baselines_selftest

Per case one Sandbox is started on the *tool image* (ubuntu 24.04 + python 3.12
+ vanir 1.1.0 + weggli 0.2.4 + git/JRE + the LLM SDKs, with this repo's ``src/``
at ``/vp/src``), and the case's ``n132/arvo:<id>-vul`` image is **mounted
read-only at /arvo** (``Sandbox.mount_image``), so the baseline sees exactly the
vulnerable tree at ``/arvo/src/<project>``.  Why not run inside the ARVO image
like ``modal_app.py`` does: Vanir's pip wheels ship pybind parser extensions
linked against glibc 2.38 / GCC-14 libstdc++ which the OSS-Fuzz-era ARVO images
(glibc 2.23-2.31) cannot load.  If the mount fails, the tree is exported from a
short-lived ARVO Sandbox as a tarball and unpacked into the tool Sandbox instead
(``--tree-transfer tar`` forces that).

Outputs under ``--out/<local_id>/``: ``<baseline>.json`` (``{local_id, baseline,
flagged: [path::function], raw, seconds, error}``), ``<baseline>.log``, and the
baseline's work/artifact dirs; one line per (case, baseline) is appended to
``--out/results.jsonl``.  The driver is light (waits on the network) and can run
on the dev node; long lists go through ``sbatch`` like everything else.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import io
import json
import os
import sys
import tarfile
import time
from typing import Dict, List, Optional

import modal

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, SRC)
from benchmarks.arvo_variant import modal_app as _modal_app  # noqa: E402
from benchmarks.arvo_variant.modal_app import (  # noqa: E402
    DEFAULT_DB, DEFAULT_DIFFS, _tar_bytes, _upload, llm_secret, load_case,
    snapshot_src)

WEGGLI_VERSION = "0.2.4"
VANIR_VERSION = "1.1.0"
BASELINES = ("vanir", "weggli")
SELF_TEST_CASE = 42487096  # muparser, tiny

app = modal.App("vp-arvo-baselines")


def tool_image() -> modal.Image:
    """Modern userland for Vanir's parser extensions + weggli + the LLM SDKs."""
    return (
        modal.Image.from_registry("ubuntu:24.04", add_python="3.12")
        .apt_install("git", "patch", "ca-certificates", "curl", "build-essential",
                     "pkg-config", "default-jre-headless")
        .run_commands(
            "curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal "
            "--default-toolchain 1.82.0",
            f"$HOME/.cargo/bin/cargo install weggli --version {WEGGLI_VERSION} "
            "--root /usr/local && weggli --version",
        )
        .pip_install(f"vanir=={VANIR_VERSION}", "openai>=1.0", "anthropic>=1.0", "httpx")
        .env({"PYTHONPATH": "/vp/src", "PYTHONUNBUFFERED": "1", "NO_COLOR": "1"})
        .add_local_dir(_modal_app.SRC_MOUNT, remote_path="/vp/src",
                       # data dirs other agents write into concurrently are not
                       # needed in the container (only db/arvo/tools is imported)
                       ignore=["**/__pycache__", "**/.pytest_cache", "**/*.pyc",
                               "**/results", "**/*.ipynb", "db/arvo/pairs/**", "**/pairs/**",
                               "db/project_zero/**", "db/linux_kernel/**",
                               "db/arvo/*.jsonl"])
    )


def arvo_image(local_id: int) -> modal.Image:
    # add_python matches modal_app.case_image so already-built layers are reused;
    # for a mount the python layer is irrelevant. Needs image builder 2026.10
    # (see modal_app.case_image) for images that already ship python.
    return modal.Image.from_registry(f"n132/arvo:{local_id}-vul", add_python="3.11")


def built_arvo_image(local_id: int) -> modal.Image:
    return arvo_image(local_id).build(app)


def _stream(p, log_path: str) -> int:
    with open(log_path, "a", encoding="utf-8", errors="replace") as fh:
        for line in p.stdout:
            fh.write(line)
            fh.flush()
        err = p.stderr.read()
        if err:
            fh.write("\n--- stderr ---\n" + err)
    return p.wait()


def _exec_rc(sb: modal.Sandbox, cmd: str, timeout: int = 600) -> tuple:
    p = sb.exec("bash", "-lc", cmd, timeout=timeout)
    out = p.stdout.read()
    err = p.stderr.read()
    return p.wait(), out, err


def _download_dir(sb: modal.Sandbox, remote: str, local: str) -> bool:
    p = sb.exec("bash", "-lc",
                f"[ -d {remote} ] && tar czf - -C {remote} . || echo -n __MISSING__",
                text=False)
    data = p.stdout.read()
    p.wait()
    if not data or data.startswith(b"__MISSING__"):
        return False
    os.makedirs(local, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        tf.extractall(local, filter="data")
    return True


def export_tree_tar(case: dict, args, log) -> bytes:
    """Fallback: tar /src/<project> out of a short-lived ARVO Sandbox."""
    lid, proj = case["local_id"], case["project"]
    log(f"[{lid}] tar route: starting ARVO sandbox to export /src/{proj}")
    sb = modal.Sandbox.create(app=app, image=built_arvo_image(lid), cpu=1,
                              memory=2048, timeout=1800)
    try:
        p = sb.exec("bash", "-lc",
                    f"cd /src && tar czf - --exclude=.git --exclude='*.o' "
                    f"--exclude='*.a' --exclude='*.so' {proj}", text=False)
        data = p.stdout.read()
        rc = p.wait()
        if rc != 0 or not data:
            raise RuntimeError(f"tar export failed rc={rc}: {p.stderr.read()[:500]}")
        log(f"[{lid}] tar route: exported {len(data) / 1e6:.1f} MB")
        return data
    finally:
        try:
            sb.terminate()
        except Exception:
            pass


def run_case(case: dict, args, secret: modal.Secret, tool_img: modal.Image, log) -> List[dict]:
    lid, proj = case["local_id"], case["project"]
    out_dir = os.path.join(args.out, str(lid))
    os.makedirs(out_dir, exist_ok=True)
    t0 = time.time()
    diff_bytes = b""
    dp = os.path.join(args.diffs, f"{lid}.diff")
    if os.path.isfile(dp):
        with open(dp, "rb") as fh:
            diff_bytes = fh.read()
    else:
        log(f"[{lid}] WARNING: no fix diff at {dp}")

    records: List[dict] = []
    sb = None
    try:
        sb = modal.Sandbox.create(app=app, image=tool_img, cpu=args.cpu,
                                  memory=args.memory, timeout=args.sandbox_timeout,
                                  secrets=[secret], workdir="/vp/src")
        tree = f"/arvo/src/{proj}"
        transfer = args.tree_transfer
        mount_err = None
        if transfer in ("mount", "auto"):
            try:
                img = built_arvo_image(lid)
                sb.mount_image("/arvo", img)
                rc, out, err = _exec_rc(sb, f"test -d {tree} && ls {tree} | head -5")
                if rc != 0:
                    raise RuntimeError(f"{tree} missing after mount: {err[:300]}")
                log(f"[{lid}] mounted ARVO image at /arvo ({tree})")
                transfer = "mount"
            except Exception as exc:  # noqa: BLE001
                mount_err = f"{type(exc).__name__}: {exc}"
                log(f"[{lid}] mount_image failed ({mount_err[:300]}); "
                    + ("falling back to tar" if args.tree_transfer == "auto" else "giving up"))
                if args.tree_transfer != "auto":
                    raise
                transfer = "tar"
        if transfer == "tar":
            data = export_tree_tar(case, args, log)
            p = sb.exec("bash", "-lc", "mkdir -p /arvo/src && tar xzf - -C /arvo/src")
            p.stdin.write(data)
            p.stdin.write_eof()
            p.stdin.drain()  # StreamWriter only transmits on drain()
            if p.wait() != 0:
                raise RuntimeError(f"tar import failed: {p.stderr.read()[-500:]}")
            rc, out, err = _exec_rc(sb, f"test -d {tree}")
            if rc != 0:
                raise RuntimeError(f"{tree} missing after tar import: {err[:300]}")
        _upload(sb, {"case.json": json.dumps(case).encode(), "fix.diff": diff_bytes}, "/vp_in")

        for bl in args.baseline:
            log_path = os.path.join(out_dir, f"{bl}.log")
            cmd = ["python3", "-m", "benchmarks.arvo_variant.baselines.run_baseline",
                   "--baseline", bl, "--case-json", "/vp_in/case.json",
                   "--diff-file", "/vp_in/fix.diff", "--tree", tree,
                   "--out-json", f"/vp_out/{bl}.json",
                   "--artifacts-dir", f"/vp_out/{bl}_artifacts",
                   "--workdir", f"/vp_out/{bl}_work", "--log", f"/vp_out/{bl}.log"]
            if bl == "vanir":
                cmd += ["--vanir-route", args.vanir_route]
            with open(log_path, "w") as fh:
                fh.write(f"# {proj} {lid} {bl} (tree via {transfer}): {' '.join(cmd)}\n")
            t1 = time.time()
            p = sb.exec("bash", "-lc", " ".join(cmd), timeout=args.sandbox_timeout)
            rc = _stream(p, log_path)
            _download_dir(sb, "/vp_out", out_dir)
            res_path = os.path.join(out_dir, f"{bl}.json")
            rec: Dict = {"local_id": lid, "project": proj, "baseline": bl,
                         "tree_transfer": transfer, "rc": rc,
                         "wall_seconds": round(time.time() - t1, 1)}
            if os.path.isfile(res_path):
                with open(res_path) as fh:
                    r = json.load(fh)
                rec.update({"flagged": r.get("flagged", []),
                            "n_flagged": len(r.get("flagged", [])),
                            "seconds": r.get("seconds"), "error": r.get("error")})
                if bl == "vanir":
                    rec["route"] = (r.get("raw") or {}).get("route")
                    rec["n_signatures"] = (r.get("raw") or {}).get("n_signatures")
                    rec["file_level"] = (r.get("raw") or {}).get("file_level")
                else:
                    raw = r.get("raw") or {}
                    rec["n_patterns"] = len(raw.get("patterns") or [])
                    rec["llm_calls"] = raw.get("llm_calls")
            else:
                rec.update({"flagged": [], "n_flagged": 0, "seconds": None,
                            "error": f"no {bl}.json produced (rc={rc})"})
            if mount_err:
                rec["mount_error"] = mount_err
            records.append(rec)
            with open(os.path.join(args.out, "results.jsonl"), "a") as fh:
                fh.write(json.dumps(rec, default=str) + "\n")
            log(f"[{lid} {proj}] {bl}: flagged={rec['n_flagged']} "
                f"seconds={rec.get('seconds')} error={rec.get('error')!r}")
    except Exception as exc:  # noqa: BLE001
        rec = {"local_id": lid, "project": proj, "baseline": "+".join(args.baseline),
               "error": f"driver: {type(exc).__name__}: {exc}"[:2000],
               "flagged": [], "n_flagged": 0,
               "wall_seconds": round(time.time() - t0, 1)}
        records.append(rec)
        with open(os.path.join(args.out, "results.jsonl"), "a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
        log(f"[{lid} {proj}] DRIVER ERROR: {rec['error']}")
    finally:
        if sb is not None:
            try:
                sb.terminate()
            except Exception:
                pass
    return records


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--cases", nargs="*", type=int, default=[], help="ARVO localIds")
    p.add_argument("--baseline", nargs="+", choices=BASELINES + ("all",),
                   default=["all"])
    p.add_argument("--self-test", action="store_true",
                   help=f"run case {SELF_TEST_CASE} with every baseline")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--diffs", default=DEFAULT_DIFFS)
    p.add_argument("--tree-transfer", choices=("auto", "mount", "tar"), default="auto")
    p.add_argument("--vanir-route", choices=("auto", "github", "local"), default="auto")
    p.add_argument("--cpu", type=float, default=4)
    p.add_argument("--memory", type=int, default=8192)
    p.add_argument("--sandbox-timeout", type=int, default=3 * 3600)
    p.add_argument("--parallel", type=int, default=3)
    p.add_argument("--out", required=True)
    args = p.parse_args(argv)
    if "all" in args.baseline:
        args.baseline = list(BASELINES)
    if args.self_test and not args.cases:
        args.cases = [SELF_TEST_CASE]
    if not args.cases:
        p.error("--cases (or --self-test) is required")
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    import config  # noqa: F401  loads .env so llm_secret() sees the keys
    os.makedirs(args.out, exist_ok=True)
    print("source snapshot:", snapshot_src(args.out))
    with open(os.path.join(args.out, "args.json"), "w") as fh:
        json.dump(vars(args), fh, indent=1)
    log_path = os.path.join(args.out, "driver.log")

    def log(msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        with open(log_path, "a") as fh:
            fh.write(line + "\n")

    secret = llm_secret()
    cases = [load_case(args.db, lid) for lid in args.cases]
    log(f"{len(cases)} case(s), baselines={args.baseline}, parallel={args.parallel}")
    failures = 0
    with app.run():
        tool_img = tool_image().build(app)
        log("tool image ready")
        with cf.ThreadPoolExecutor(max_workers=args.parallel) as ex:
            futs = {ex.submit(run_case, c, args, secret, tool_img, log): c for c in cases}
            for fut in cf.as_completed(futs):
                c = futs[fut]
                try:
                    for rec in fut.result():
                        if rec.get("error"):
                            failures += 1
                        log(f"[{c['local_id']} {c['project']}] {rec['baseline']}: "
                            f"{rec['n_flagged']} flagged, {rec.get('wall_seconds')}s wall; "
                            f"flagged={rec['flagged']}")
                except Exception as exc:  # noqa: BLE001
                    failures += 1
                    log(f"[{c['local_id']}] DRIVER ERROR: {type(exc).__name__}: {exc}")
    log(f"done; {failures} baseline run(s) with errors; results in {args.out}/results.jsonl")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

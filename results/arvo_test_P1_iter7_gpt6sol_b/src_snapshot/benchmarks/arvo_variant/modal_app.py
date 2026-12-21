"""Run ``oss_fuzz.run_poc`` for ARVO cases on Modal, one Sandbox per case.

    cd src && uv run --with modal python -m benchmarks.arvo_variant.modal_app \
        --cases 25402 --mode poc -n 5 -m 20 --out results/arvo_variant_<ts>

For every case this starts a Sandbox on the ``n132/arvo:<id>-vul`` image (plus
python 3.11, fuzz-introspector's frontends and the LLM SDKs), mounts this
repo's ``src/`` at ``/vp/src``, runs the vul stage, tars the artifacts out, and
— when harnesses were accepted and ``--no-fix`` is not given — starts a second
Sandbox on the ``-fix`` image, uploads the accepted harnesses, and runs the fix
stage. Results land under ``--out/<local_id>/`` as ``vul.json``, ``fix.json``,
``vul.log``, ``fix.log`` and ``artifacts/``; one line per case is appended to
``--out/results.jsonl``.

No Docker daemon is needed anywhere: the ARVO image *is* the Sandbox image.
The driver itself is light (it waits on the network), so it can run on the
cluster's dev node for short lists; longer sweeps go through ``sbatch`` like
everything else (see ``scripts/arvo_sweep.sbatch``).
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import io
import json
import os
import sqlite3
import sys
import tarfile
import time
from typing import List, Optional

import modal

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
SRC = os.path.join(REPO, "src")
DEFAULT_DB = os.path.expanduser("~/data/arvo/arvo.db")
DEFAULT_DIFFS = os.path.expanduser("~/data/arvo/diffs")

# fuzz-introspector's frontends import every tree-sitter grammar unconditionally;
# its own requirements pin matplotlib/lxml/atheris, which do not build in the
# OSS-Fuzz base image, hence --no-deps plus the explicit list.
FI_DEPS = ["tree-sitter==0.23.2", "tree-sitter-c==0.23.4", "tree-sitter-cpp==0.23.4",
           "tree-sitter-go==0.23.4", "tree-sitter-java==0.23.5",
           "tree-sitter-rust==0.23.2", "tree-sitter-python==0.23.6",
           "tree-sitter-languages==1.10.2", "PyYAML==6.0.1", "networkx",
           "cxxfilt==0.3.0", "rust-demangler", "tqdm", "psutil", "toml"]
LLM_DEPS = ["openai>=1.0", "anthropic>=1.0", "httpx"]

app = modal.App("vp-arvo-variant")

# The source tree mounted into every sandbox. A per-run SNAPSHOT of src/, not
# the live checkout: Modal re-reads the mounted directory while each sandbox
# is created, and an edit landing mid-sweep fails that case with "<file> was
# modified during build process" (it cost 16 cases of the first S0 sweep).
# The snapshot also records exactly which code produced a run's results.
SRC_MOUNT = SRC


def snapshot_src(out_dir: str) -> str:
    """Copy src/ into <out_dir>/src_snapshot and point SRC_MOUNT at it."""
    global SRC_MOUNT
    dest = os.path.join(out_dir, "src_snapshot")
    if not os.path.isdir(dest):
        import shutil
        # src/db/*/pairs is large (ARVO ~200 MB) and never needed
        # in-container; db/arvo/tools is (the baselines import it).
        shutil.copytree(SRC, dest, ignore=shutil.ignore_patterns(
            "__pycache__", ".pytest_cache", "*.pyc", "pairs", "*.jsonl",
            "*.patch", "results", "*.egg-info", "*.ipynb"))
    SRC_MOUNT = dest
    return dest


def case_image(local_id: int, which: str) -> modal.Image:
    # NB: with image builders before 2026.10, add_python runs
    # `ln -s python3 python`, which fails on ARVO images that already have
    # /usr/local/bin/python (upx, opencv, quickjs, poco, some -fix images);
    # setup_dockerfile_commands run after that step, so they cannot help.
    # The sbatch launchers export MODAL_IMAGE_BUILDER_VERSION=2026.10, whose
    # standalone python ships a `python` binary and skips the link
    # (verified with image_check.py on the failing images).
    return (modal.Image.from_registry(f"n132/arvo:{local_id}-{which}",
                                      add_python="3.11")
            # pip_install runs `python -m pip`; make sure that name resolves to
            # the python add_python installed even if a cached base layer lost
            # the symlink (it happened once, see the note above).
            .run_commands("test -x /usr/local/bin/python || "
                          "ln -s /usr/local/bin/python3 /usr/local/bin/python")
            .pip_install(*FI_DEPS, *LLM_DEPS)
            .pip_install("fuzz-introspector==0.1.10", extra_options="--no-deps")
            .env({"PYTHONPATH": "/vp/src", "PYTHONUNBUFFERED": "1"})
            .add_local_dir(SRC_MOUNT, remote_path="/vp/src",
                           ignore=["**/__pycache__", "**/.pytest_cache",
                                   "**/*.pyc"]))


def llm_secret() -> modal.Secret:
    """The LLM backend's environment, taken from this process (config loaded .env)."""
    keys = ("LLM_BACKEND", "ANTHROPIC_API_KEY", "ANTHROPIC_MODEL", "ANTHROPIC_EFFORT",
            "OPENAI_API_KEY", "OPENAI_MODEL", "LOCAL_LLM_MODEL",
            "LOCAL_LLM_BASE_URL", "LOCAL_LLM_API_KEY",
            "OPENAI_REASONING_EFFORT", "OPENAI_MAX_COMPLETION_TOKENS",
            "LLM_TIMEOUT_SECONDS", "LLM_STREAM", "INTROSPECTOR_TIMEOUT_SECONDS")
    env = {k: os.environ[k] for k in keys if os.environ.get(k)}
    return modal.Secret.from_dict(env)


def load_case(db: str, local_id: int) -> dict:
    con = sqlite3.connect(db)
    try:
        cur = con.execute(
            "select localId, project, fuzz_target, sanitizer, language, "
            "crash_type, crash_output, fix_commit, repo_addr, patch_url, "
            "report, fuzz_engine from arvo where localId=?", (local_id,))
        row = cur.fetchone()
    finally:
        con.close()
    if row is None:
        raise KeyError(f"no ARVO case {local_id}")
    keys = ["local_id", "project", "fuzz_target", "sanitizer", "language",
            "crash_type", "crash_output", "fix_commit", "repo_addr", "patch_url",
            "report", "fuzz_engine"]
    return dict(zip(keys, row))


def _tar_bytes(files: dict) -> bytes:
    """{arcname: bytes} -> tar.gz bytes."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = int(time.time())
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _upload(sb: modal.Sandbox, files: dict, dest: str) -> None:
    p = sb.exec("bash", "-lc", f"mkdir -p {dest} && tar xzf - -C {dest}")
    p.stdin.write(_tar_bytes(files))
    p.stdin.write_eof()
    # Modal's StreamWriter only sends on drain(); without it tar waits on
    # stdin forever and the whole stage hangs silently.
    p.stdin.drain()
    rc = p.wait()
    if rc != 0:
        raise RuntimeError(f"upload to {dest} failed (rc={rc}): "
                           f"{p.stderr.read()[-500:]}")


def _download_dir(sb: modal.Sandbox, remote: str, local: str) -> bool:
    # base64 on the way out: the exec stdout stream is text-decoded by the
    # client, so raw gzip bytes would fail to decode.
    p = sb.exec("bash", "-lc",
                f"[ -d {remote} ] && tar czf - -C {remote} . | base64 -w0 "
                f"|| echo __MISSING__")
    text = p.stdout.read()
    p.wait()
    if not text or text.startswith("__MISSING__"):
        return False
    data = base64.b64decode(text.strip())
    os.makedirs(local, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        tf.extractall(local, filter="data")
    return True


def _stream(p, log_path: str) -> int:
    with open(log_path, "a", encoding="utf-8", errors="replace") as fh:
        for line in p.stdout:
            fh.write(line)
            fh.flush()
        err = p.stderr.read()
        if err:
            fh.write("\n--- stderr ---\n" + err)
    return p.wait()


def run_stage(case: dict, which: str, cmd: List[str], upload: Optional[dict],
              out_dir: str, *, cpu: float, memory: int, timeout: int,
              secret: modal.Secret) -> dict:
    """One Sandbox, one stage. Returns the results JSON (or an error record)."""
    lid = case["local_id"]
    log_path = os.path.join(out_dir, f"{which}.log")
    with open(log_path, "w") as fh:
        fh.write(f"# {case['project']} {lid} {which}: {' '.join(cmd)}\n")
    try:
        img = case_image(lid, which)
        sb = modal.Sandbox.create(
            app=app, image=img, cpu=cpu, memory=memory, timeout=timeout,
            secrets=[secret], workdir="/vp/src")
    except Exception as exc:  # image pull/build failures surface here
        return {"local_id": lid, "stage": which, "status": "sandbox_error",
                "error": f"{type(exc).__name__}: {exc}"[:2000]}
    try:
        _upload(sb, {"case.json": json.dumps(case).encode()} | (upload or {}),
                "/vp_in")
        p = sb.exec("bash", "-lc", " ".join(cmd))
        rc = _stream(p, log_path)
        _download_dir(sb, "/vp_out", out_dir)
        res_path = os.path.join(out_dir, f"{which}.json")
        if os.path.isfile(res_path):
            with open(res_path) as fh:
                rec = json.load(fh)
        else:
            rec = {"local_id": lid, "stage": which,
                   "status": f"no results json (rc={rc})"}
        rec["rc"] = rc
        return rec
    finally:
        try:
            sb.terminate()
        except Exception:
            pass


def run_case(case: dict, args, secret) -> dict:
    lid = case["local_id"]
    out_dir = os.path.join(args.out, str(lid))
    os.makedirs(out_dir, exist_ok=True)
    diff_rel = None
    if args.mode in ("poc+diff", "diff"):
        dp = os.path.join(args.diffs, f"{lid}.diff")
        if os.path.isfile(dp):
            with open(dp, "rb") as fh:
                diff_bytes = fh.read()
            diff_rel = "fix.diff"
        else:
            diff_bytes = b""
    common = ["python3", "-m", "oss_fuzz.run_poc", "--case-json", "/vp_in/case.json",
              "--artifacts-dir", "/vp_out/artifacts",
              "--compile-timeout", str(args.compile_timeout)]
    if args.model:
        common += ["--model", args.model]
    vul_cmd = common + ["--stage", "vul", "--mode", args.mode,
                        "-n", str(args.n), "-m", str(args.m),
                        "--verify-timeout", str(args.verify_timeout),
                        "--results-json", "/vp_out/vul.json",
                        "--bug-kind", args.bug_kind]
    upload = {}
    if diff_rel:
        vul_cmd += ["--diff-file", f"/vp_in/{diff_rel}"]
        upload[diff_rel] = diff_bytes
    if args.region_only:
        vul_cmd.append("--region-only")
    if args.root_cause_statement:
        vul_cmd.append("--root-cause-statement")
    if args.no_crash_triage:
        vul_cmd.append("--no-crash-triage")
    if args.screen_seconds is not None:
        vul_cmd += ["--screen-seconds", str(args.screen_seconds)]
    if args.dry_run:
        vul_cmd.append("--dry-run")
    t0 = time.time()
    vul = run_stage(case, "vul", vul_cmd, upload, out_dir, cpu=args.cpu,
                    memory=args.memory, timeout=args.sandbox_timeout,
                    secret=secret)
    summary = {"local_id": lid, "project": case["project"], "mode": args.mode,
               "vul": {k: vul.get(k) for k in (
                   "status", "rc", "poc_reproduced", "bug_kind", "region_source",
                   "region_size", "attempts", "harnesses_accepted", "signatures",
                   "triage_rejected", "screen_rejected", "triage_calls",
                   "token_usage", "seconds", "infra_error", "error")}}
    accepted = vul.get("accepted") or []
    if ((accepted and not args.region_only) or args.fix_screen) and not args.no_fix:
        files = {}
        for a in accepted:
            local = os.path.join(out_dir, "artifacts", f"arvo-{lid}", "accepted",
                                 os.path.basename(a["file"]))
            if os.path.isfile(local):
                with open(local, "rb") as fh:
                    files[os.path.basename(local)] = fh.read()
        fix_cmd = common + ["--stage", "fix", "--harness-dir", "/vp_in/harnesses",
                            "--fuzz-timeout", str(args.fuzz_timeout),
                            "--results-json", "/vp_out/fix.json"]
        fix = run_stage(case, "fix", fix_cmd,
                        {f"harnesses/{k}": v for k, v in files.items()},
                        out_dir, cpu=args.cpu, memory=args.memory,
                        timeout=args.sandbox_timeout, secret=secret)
        summary["fix"] = {k: fix.get(k) for k in (
            "status", "rc", "poc_crashes_fix", "poc_fix_signature", "seconds", "error")}
        summary["fix"]["harnesses"] = [
            {k: h.get(k) for k in ("harness", "built", "triggered", "signature",
                                   "found_by", "needs_triage", "fault", "reached",
                                   "poc_through_harness_crashes")}
            for h in (fix.get("harnesses") or [])]
        summary["fix"]["siblings"] = len(fix.get("siblings") or [])
        summary["fix"]["oracle_claims"] = len(fix.get("oracle_claims") or [])
    summary["wall_seconds"] = time.time() - t0
    with open(os.path.join(args.out, "results.jsonl"), "a") as fh:
        fh.write(json.dumps(summary, default=str) + "\n")
    return summary


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--cases", nargs="+", type=int, required=True,
                   help="ARVO localIds")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--diffs", default=DEFAULT_DIFFS,
                   help="dir of <localId>.diff files (poc+diff / diff modes)")
    p.add_argument("--mode", choices=("poc", "poc+diff", "diff"), default="poc")
    p.add_argument("--bug-kind", choices=("auto", "crashing", "semantic"),
                   default="auto")
    p.add_argument("--region-only", action="store_true")
    p.add_argument("--root-cause-statement", action="store_true",
                   help="iteration 3 prompt: root-cause statement + per-harness hypothesis")
    p.add_argument("--no-crash-triage", action="store_true",
                   help="iteration 7 off: no LLM triage of trigger-gate crashes")
    p.add_argument("--screen-seconds", type=int, default=None,
                   help="iteration 7: fork-mode screen seconds per accepted harness "
                        "(run_poc default 90; 0 = skip)")
    p.add_argument("--no-fix", action="store_true")
    p.add_argument("--fix-screen", action="store_true",
                   help="run the fix stage even with no accepted harness (PoC "
                        "replay on the fixed build only; a pre-test screen)")
    p.add_argument("-n", type=int, default=5)
    p.add_argument("-m", type=int, default=20)
    p.add_argument("--verify-timeout", type=int, default=120)
    p.add_argument("--fuzz-timeout", type=int, default=300)
    p.add_argument("--compile-timeout", type=int, default=3600)
    p.add_argument("--sandbox-timeout", type=int, default=4 * 3600)
    p.add_argument("--cpu", type=float, default=4)
    p.add_argument("--memory", type=int, default=8192)
    p.add_argument("--parallel", type=int, default=4)
    p.add_argument("--model", default=None)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--out", required=True)
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    sys.path.insert(0, SRC)
    import config  # noqa: F401  loads .env so llm_secret() sees the keys
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "args.json"), "w") as fh:
        json.dump(vars(args), fh, indent=1)
    print("source snapshot:", snapshot_src(args.out))
    secret = llm_secret()
    cases = [load_case(args.db, lid) for lid in args.cases]
    print(f"{len(cases)} case(s), mode={args.mode}, parallel={args.parallel}")
    failures = 0
    with app.run(), cf.ThreadPoolExecutor(max_workers=args.parallel) as ex:
        futs = {ex.submit(run_case, c, args, secret): c for c in cases}
        for fut in cf.as_completed(futs):
            c = futs[fut]
            try:
                s = fut.result()
                v = s["vul"]
                fx = s.get("fix") or {}
                print(f"[{c['local_id']} {c['project']}] vul={v.get('status')} "
                      f"accepted={v.get('harnesses_accepted')} "
                      f"attempts={v.get('attempts')} "
                      f"fix_siblings={fx.get('siblings')} "
                      f"({s['wall_seconds']:.0f}s)")
            except Exception as exc:
                failures += 1
                print(f"[{c['local_id']} {c['project']}] DRIVER ERROR: "
                      f"{type(exc).__name__}: {exc}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

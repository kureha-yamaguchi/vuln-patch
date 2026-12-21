"""End-to-end test of the OSS-CRS wrapper (oss-crs/) in a Modal VM Sandbox.

The dev node may not build or run containers, so the whole quickstart flow
(clone ossf/oss-crs + google/oss-fuzz, prepare, build-target, run, artifacts,
hand-rebuild of one report bundle) runs inside a Modal Sandbox with
``runtime="vm"`` whose entrypoint is dockerd. This script only ships the repo
subset the CRS needs, streams the sandbox log, and downloads the artifacts.

    cd src && uv run --with modal python ../scripts/oss_crs/modal_test.py \
        --target muparser --run-timeout 3000

Targets:
  muparser   ARVO case 42487096 (image n132/arvo:42487096-vul supplies the
             vulnerable tree, the PoC and the build.sh of the day); the
             OSS-Fuzz project dir comes from google/oss-fuzz/projects/muparser
             and the source is pinned with --target-source-path.
  libxml2    the quickstart target (`xml` harness); needs --pov <file>.

The LLM key is read from the repo-root .env (ANTHROPIC_API_KEY) and passed
into the sandbox as a modal.Secret; it is never printed.
"""
from __future__ import annotations

import argparse
import io
import os
import sys
import tarfile
import time

import modal

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
APP_NAME = "vp-oss-crs-demo"
# What the CRS image builds need from the repo (see the .dockerignore files).
SHIP = ["src/config.py", "src/llm.py", "src/variant.py", "src/oss_fuzz",
        "oss-crs", "pyproject.toml"]
SECRET_KEYS = ("ANTHROPIC_API_KEY", "LLM_BACKEND", "ANTHROPIC_MODEL", "ANTHROPIC_EFFORT",
               "OPENAI_API_KEY", "OPENAI_MODEL", "OPENAI_REASONING_EFFORT")


def dotenv(path: str) -> dict:
    env = {}
    if not os.path.isfile(path):
        return env
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip('"').strip("'")
            if v:
                env[k] = v
    return env


def repo_tar(repo: str = REPO) -> bytes:
    buf = io.BytesIO()

    def keep(ti: tarfile.TarInfo):
        base = os.path.basename(ti.name)
        if base in ("__pycache__", ".pytest_cache") or base.endswith(".pyc"):
            return None
        if "/oss_fuzz/tests" in ti.name:
            return None
        return ti

    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel in SHIP + ["registry"]:
            if rel == "registry" and not os.path.isdir(os.path.join(repo, rel)):
                continue  # only the standalone package carries registry/<name>.yaml
            tar.add(os.path.join(repo, rel), arcname=rel, filter=keep)
    return buf.getvalue()


def sandbox_image() -> modal.Image:
    # Docker from Docker's own apt repo so buildx and compose v2 are present
    # (oss-crs uses `docker buildx bake/build` and `docker compose`).
    return (
        modal.Image.from_registry("ubuntu:24.04")
        .env({"DEBIAN_FRONTEND": "noninteractive"})
        .apt_install("ca-certificates", "curl", "git", "gnupg", "rsync", "tar",
                     "python3", "python3-venv", "jq", "iproute2")
        .run_commands(
            "install -m 0755 -d /etc/apt/keyrings",
            "curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc",
            'echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] '
            'https://download.docker.com/linux/ubuntu noble stable" > /etc/apt/sources.list.d/docker.list',
            "apt-get update && apt-get install -y docker-ce docker-ce-cli containerd.io "
            "docker-buildx-plugin docker-compose-plugin && rm -rf /var/lib/apt/lists/*",
            "curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh",
        )
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--target", choices=("muparser", "libxml2"), default="muparser")
    ap.add_argument("--pov", default=None, help="libxml2: a crashing input for `xml`")
    ap.add_argument("--arvo-case", default=None,
                    help="libxml2: take the vulnerable tree, PoC and project files "
                         "from n132/arvo:<id>-vul instead of --pov (target `xml`)")
    ap.add_argument("--run-timeout", type=int, default=3000,
                    help="`oss-crs run --timeout` and VP_RUN_TIMEOUT (seconds)")
    ap.add_argument("--sandbox-timeout", type=int, default=3 * 3600)
    ap.add_argument("--cpu", type=float, default=8)
    ap.add_argument("--memory", type=int, default=32768, help="MiB")
    ap.add_argument("--out-dir", default=os.path.join(HERE, "runs", time.strftime("%Y%m%d_%H%M%S")))
    ap.add_argument("--keep", action="store_true", help="do not terminate the sandbox at the end")
    ap.add_argument("--skip-reproduce", action="store_true")
    ap.add_argument("--registry", action="store_true",
                    help="drop `source` from the compose entry and add the package's "
                         "registry/<name>.yaml to the oss-crs checkout, so oss-crs "
                         "clones the CRS from GitHub at the pinned tag (needs --repo "
                         "pointing at a pushed crs-vuln-patch-variant checkout)")
    ap.add_argument("--repo", default=REPO,
                    help="repository root to ship as the CRS source (default: this repo; "
                         "pass the standalone crs-vuln-patch-variant checkout to test the package)")
    args = ap.parse_args()

    env = dotenv(os.path.join(REPO, ".env"))
    secret_env = {k: os.environ.get(k) or env.get(k) for k in SECRET_KEYS}
    secret_env = {k: v for k, v in secret_env.items() if v}
    if "ANTHROPIC_API_KEY" not in secret_env:
        print("ANTHROPIC_API_KEY not found in the environment or the repo .env", file=sys.stderr)
        return 2
    secret_env.setdefault("LLM_BACKEND", "anthropic")

    os.makedirs(args.out_dir, exist_ok=True)
    log_path = os.path.join(args.out_dir, "sandbox.log")
    print(f"out dir: {args.out_dir}")
    print(f"crs source: {os.path.abspath(args.repo)}  backend: {secret_env.get('LLM_BACKEND')}")

    app = modal.App.lookup(APP_NAME, create_if_missing=True)
    t0 = time.time()
    sb = modal.Sandbox.create(
        "dockerd",
        app=app,
        image=sandbox_image(),
        runtime="vm",
        cpu=args.cpu,
        memory=args.memory,
        timeout=args.sandbox_timeout,
        secrets=[modal.Secret.from_dict(secret_env)],
        readiness_probe=modal.Probe.with_exec("docker", "info", interval_ms=1000),
    )
    print(f"sandbox {sb.object_id} created; waiting for dockerd ...")
    sb.wait_until_ready()
    print(f"dockerd ready after {time.time() - t0:.0f}s")

    try:
        tar_local = os.path.join(args.out_dir, "vuln-patch.tar.gz")
        with open(tar_local, "wb") as fh:
            fh.write(repo_tar(os.path.abspath(args.repo)))
        sb.filesystem.copy_from_local(tar_local, "/root/vuln-patch.tar.gz")
        sb.filesystem.copy_from_local(os.path.join(HERE, "sandbox_test.sh"), "/root/sandbox_test.sh")
        if args.pov:
            sb.filesystem.copy_from_local(args.pov, "/root/pov.bin")

        cmd = ([f"ARVO_CASE={args.arvo_case}"] if args.arvo_case else []) + \
              (["REGISTRY_MODE=1"] if args.registry else []) + \
              ["bash", "/root/sandbox_test.sh", args.target, str(args.run_timeout),
               "/root/pov.bin" if args.pov else "-",
               "0" if args.skip_reproduce else "1"]
        p = sb.exec("bash", "-c", " ".join(cmd) + " 2>&1")
        with open(log_path, "w") as lf:
            for line in p.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                lf.write(line)
        rc = p.wait()
        print(f"\nsandbox_test.sh exit {rc} after {time.time() - t0:.0f}s")

        # Collect what the run left behind.
        out = os.path.join(args.out_dir, "demo_artifacts.tgz")
        try:
            sb.filesystem.copy_to_local("/root/demo_artifacts.tgz", out)
        except Exception as exc:  # noqa: BLE001  (size limit etc.)
            print(f"copy_to_local failed ({exc}); falling back to base64 over exec")
            try:
                import base64
                q = sb.exec("base64", "-w0", "/root/demo_artifacts.tgz")
                data = base64.b64decode(q.stdout.read())
                q.wait()
                with open(out, "wb") as fh:
                    fh.write(data)
            except Exception as exc2:  # noqa: BLE001
                print(f"no artifacts tarball: {exc2}")
                out = None
        if out and os.path.isfile(out):
            print(f"artifacts: {out} ({os.path.getsize(out)} bytes)")
        return rc
    finally:
        if args.keep:
            print(f"sandbox kept: {sb.object_id} (terminate with `modal sandbox terminate`)")
        else:
            sb.terminate()
            print("sandbox terminated")


if __name__ == "__main__":
    sys.exit(main())

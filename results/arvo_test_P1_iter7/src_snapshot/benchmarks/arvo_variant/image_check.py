"""Build a case image and report what python / tooling the sandbox sees.

    MODAL_IMAGE_BUILDER_VERSION=2026.10 \
    uv run --with modal python -m benchmarks.arvo_variant.image_check 389754841:fix 42494623:vul

Used to validate an image-builder change: Modal's add_python emits
``ln -s python3 python`` only for standalone releases before 2024-10-08, and
that step fails on ARVO images that already ship /usr/local/bin/python
(upx, opencv, quickjs, poco, some -fix images). Builder 2026.10 uses a newer
release and skips the link.
"""
from __future__ import annotations

import os
import sys
import time

import modal

from benchmarks.arvo_variant.modal_app import app, case_image, snapshot_src  # noqa: F401


def main(argv=None) -> int:
    argv = argv or sys.argv[1:]
    print("MODAL_IMAGE_BUILDER_VERSION =", os.environ.get("MODAL_IMAGE_BUILDER_VERSION"))
    with app.run():
        for spec in argv:
            lid, which = spec.split(":")
            t0 = time.time()
            try:
                img = case_image(int(lid), which)
                sb = modal.Sandbox.create(app=app, image=img, cpu=1, memory=2048,
                                          timeout=600, workdir="/vp/src")
            except Exception as exc:  # noqa: BLE001
                print(f"[{spec}] image/sandbox FAILED after {time.time() - t0:.0f}s: "
                      f"{type(exc).__name__}: {str(exc)[:300]}")
                continue
            p = sb.exec("bash", "-lc",
                        "echo python=$(command -v python) $(python -V 2>&1); "
                        "echo python3=$(command -v python3) $(python3 -V 2>&1); "
                        "python3 -c 'import fuzz_introspector, anthropic, yaml; print(\"deps ok\")'; "
                        "ls -la /usr/local/bin/python*; command -v arvo; ls /out | head -3")
            out = p.stdout.read()
            p.wait()
            print(f"[{spec}] ok in {time.time() - t0:.0f}s\n" + out)
            sb.terminate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

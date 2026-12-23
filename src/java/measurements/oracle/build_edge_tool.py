"""Build the offline edge tool and runtime; JDK 21 instrumenter, Java 8 runtime.
The instrumenter classpath must include all original project/dependency classes.
"""

import argparse, os, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPORTS = [
    "--add-exports",
    "java.base/jdk.internal.org.objectweb.asm=ALL-UNNAMED",
    "--add-exports",
    "java.base/jdk.internal.org.objectweb.asm.tree=ALL-UNNAMED",
]


def run(cmd, **kw):
    return subprocess.run([str(x) for x in cmd], check=True, **kw)


def build(dest):
    dest = Path(dest).resolve()
    runtime = dest / "runtime"
    tool = dest / "tool"
    runtime.mkdir(parents=True, exist_ok=True)
    tool.mkdir(parents=True, exist_ok=True)
    run(["javac", "--release", "8", "-d", runtime, HERE / "src/cfgcov/Recorder.java"])
    run(["javac", *EXPORTS, "-d", tool, HERE / "src/cfgcov/EdgeInstrumenter.java"])
    return runtime, tool


def instrument(tool, original, output, manifest, classpath=""):
    cp = os.pathsep.join([str(tool), str(original)] + ([classpath] if classpath else []))
    run(["java", *EXPORTS, "-cp", cp, "cfgcov.EdgeInstrumenter", original, output, manifest])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--classes", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument(
        "--classpath",
        default="",
        help="Additional original dependency jars/classes, using native classpath separator",
    )
    a = p.parse_args()
    a.out = a.out.resolve()
    a.out.mkdir(parents=True, exist_ok=True)
    rt, tool = build(a.out / "build")
    instrument(
        tool,
        a.classes.resolve(),
        a.out / "instrumented",
        a.out / "edge_manifest.jsonl",
        a.classpath,
    )
    print("Runtime classpath:", rt)


if __name__ == "__main__":
    main()

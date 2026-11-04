#!/usr/bin/env python3
"""OSS-CRS glue for the vuln-patch variant-harness pipeline (stdlib only).

Two sub-commands, both called from entry.sh:

  case    write the ArvoCase JSON that ``oss_fuzz.run_poc`` expects, filled
          from the OSS-CRS run environment (target, harness, language, ...)
  submit  turn the campaign's artifacts directory into OSS-CRS submissions:
            report         one bundle per accepted harness (harness source,
                           crashing input, sanitizer report, region files,
                           the PoV, metadata and a reproduce.sh)
            pov            the harness's crashing input, when it also crashes
                           the project's OWN target (the pristine build)
            bug-candidate  a SARIF 2.1.0 record of the crash location

The interface gap this bridges: an OSS-CRS PoV is an input to an existing
harness, whereas the pipeline's output is a NEW harness plus its input, so
the harness travels as a `report` bundle and only inputs that re-enter the
project's own target become PoVs.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time

CRS_NAME = "crs-vuln-patch-variant"
CRS_VERSION = "0.1.0"
SAN_SHORT = {"address": "asan", "memory": "msan", "undefined": "ubsan"}

try:  # the pipeline is on PYTHONPATH inside the module image
    from oss_fuzz.arvo import DEFAULT_FUZZER_ARGS, SANITIZER_ENV
except Exception:  # pragma: no cover - standalone use
    SANITIZER_ENV = {
        "ASAN_OPTIONS": "detect_leaks=0:symbolize=1:handle_abort=1:handle_segv=1",
        "UBSAN_OPTIONS": "print_stacktrace=1:symbolize=1",
    }
    DEFAULT_FUZZER_ARGS = ["-rss_limit_mb=2560", "-timeout=25"]

_FRAME_RE = re.compile(
    r"#(\d+)\s+0x[0-9a-fA-F]+\s+in\s+(.+?)\s+(/[^\s:]+):(\d+)(?::\d+)?")
_ERR_RE = re.compile(r"ERROR: (?:Address|Memory|UndefinedBehavior|Leak|Thread)"
                     r"Sanitizer: ([A-Za-z0-9_-]+)")
_SUMMARY_RE = re.compile(r"SUMMARY: \w+Sanitizer: ([A-Za-z0-9_-]+)")
_CRASH_MARKERS = ("ERROR: AddressSanitizer", "ERROR: MemorySanitizer",
                  "ERROR: UndefinedBehaviorSanitizer", "ERROR: LeakSanitizer",
                  "libFuzzer: deadly signal", "runtime error:")
_SKIP_PATH = ("/llvm-project/", "compiler-rt", "/aflplusplus/", "/honggfuzz/",
              "/libfuzzer/")


def log(msg: str) -> None:
    print(f"[vp_crs] {msg}", flush=True)


def run_libcrs(*args: str) -> bool:
    cmd = ["libCRS", *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        log(f"libCRS {' '.join(args)} failed to run: {exc}")
        return False
    tail = (proc.stdout + proc.stderr).strip().splitlines()[-3:]
    log(f"libCRS {' '.join(args)} -> rc={proc.returncode} {' | '.join(tail)}")
    return proc.returncode == 0


# --------------------------------------------------------------------------
# case
# --------------------------------------------------------------------------
def cmd_case(args) -> int:
    lang = (os.environ.get("FUZZING_LANGUAGE") or "c").strip().lower()
    lang = "c" if lang == "c" else "c++" if lang in ("c++", "cpp", "cxx") else lang
    san = (os.environ.get("SANITIZER") or "address").strip().lower()
    case = {
        "local_id": 0,
        "project": os.environ.get("OSS_CRS_TARGET") or "target",
        "fuzz_target": os.environ.get("OSS_CRS_TARGET_HARNESS") or "",
        "sanitizer": SAN_SHORT.get(san, san),
        "language": lang,
        "crash_type": None,
        "crash_output": "",
        "fix_commit": None,
        "repo_addr": None,
        "patch_url": None,
        "report": None,
        "fuzz_engine": os.environ.get("FUZZING_ENGINE") or "libfuzzer",
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(case, fh, indent=1)
    return 0


# --------------------------------------------------------------------------
# submit
# --------------------------------------------------------------------------
def _read(path: str | None, limit: int | None = None) -> str:
    if not path or not os.path.isfile(path):
        return ""
    with open(path, errors="replace") as fh:
        text = fh.read()
    return text[-limit:] if limit and len(text) > limit else text


def parse_report(text: str, src_root: str) -> dict:
    """Crash type and the project frames of a sanitizer report."""
    crash_type = None
    m = _ERR_RE.search(text) or _SUMMARY_RE.search(text)
    if m:
        crash_type = m.group(1)
    elif "libFuzzer: deadly signal" in text:
        crash_type = "deadly-signal"
    elif "libFuzzer: timeout" in text:
        crash_type = "timeout"
    frames = []
    seen = set()
    for num, func, path, line in _FRAME_RE.findall(text):
        if any(s in path for s in _SKIP_PATH):
            continue
        func = func.split("(")[0].strip()
        key = (func, path, line)
        if key in seen:
            continue
        seen.add(key)
        frames.append({"frame": int(num), "function": func, "file": path,
                       "line": int(line)})
        if len(frames) >= 8:
            break
    return {"crash_type": crash_type, "frames": frames}


def check_pov(binary: str, testcase: str, timeout: int = 120) -> dict:
    """Run the project's own (pristine) target on one input."""
    env = dict(os.environ)
    env.update(SANITIZER_ENV)
    binary, testcase = os.path.abspath(binary), os.path.abspath(testcase)
    cmd = [binary, *DEFAULT_FUZZER_ARGS, testcase]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              errors="replace", env=env,
                              cwd=os.path.dirname(binary), timeout=timeout)
        out, rc, timed_out = proc.stdout + "\n" + proc.stderr, proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        out, rc, timed_out = str(exc.stdout or "") + str(exc.stderr or ""), -1, True
    except OSError as exc:
        out, rc, timed_out = f"cannot run {binary}: {exc}", 127, False
    crashed = (rc != 0 and not timed_out
               and any(mk in out for mk in _CRASH_MARKERS))
    return {"crashed": crashed, "returncode": rc, "timed_out": timed_out,
            "output": out}


def sarif_for(name: str, info: dict, crash_type: str | None, project_dir: str,
              src_root: str, message: str) -> dict | None:
    frames = info.get("frames") or []
    if not frames:
        return None
    rule = crash_type or "crash"

    def rel(path: str) -> str:
        for base in (project_dir, src_root):
            if base and path.startswith(base.rstrip("/") + "/"):
                return path[len(base.rstrip("/")) + 1:]
        return path.lstrip("/")

    def location(fr: dict) -> dict:
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": rel(fr["file"]),
                                     "uriBaseId": "SRCROOT"},
                "region": {"startLine": fr["line"]},
            },
            "logicalLocations": [{"name": fr["function"], "kind": "function"}],
        }

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": CRS_NAME, "version": CRS_VERSION,
                "informationUri": "https://github.com/kureha-yamaguchi/vuln-patch",
                "rules": [{"id": rule,
                           "shortDescription": {"text": f"{rule} reached by a "
                                                        "generated variant harness"}}],
            }},
            "originalUriBaseIds": {"SRCROOT": {"uri": "file://" + project_dir.rstrip("/") + "/"}},
            "results": [{
                "ruleId": rule,
                "level": "error",
                "message": {"text": message},
                "locations": [location(frames[0])],
                "codeFlows": [{"threadFlows": [{"locations": [
                    {"location": location(fr)} for fr in frames]}]}],
                "properties": {"harness": name, "crs": CRS_NAME},
            }],
        }],
    }


def _reproduce_sh(project_dir: str, rel_path: str | None, harness_file: str,
                  fuzz_target: str, crash_name: str | None) -> str:
    dest = f'"$SRC/{rel_path}"' if rel_path else f'"$SRC/<path the build compiles into {fuzz_target}>"'
    crash = f"/bundle/crash/{crash_name}" if crash_name else "<crashing input>"
    # The stock `compile` script needs the OSS-Fuzz build options that oss-crs
    # injects at run time; a plain `docker run` does not set them.
    build_env = " ".join(
        f"{k}=${{{k}:-{os.environ.get(k) or default}}}" for k, default in (
            ("FUZZING_ENGINE", "libfuzzer"), ("SANITIZER", "address"),
            ("ARCHITECTURE", "x86_64"), ("FUZZING_LANGUAGE", "c")))
    return f"""#!/bin/bash
# Rebuild this harness by hand inside the target's OSS-Fuzz builder image and
# replay its crashing input. The image is the one oss-crs built for the
# target (`docker images | grep <project>`; tag <project>:<repo-hash>), or any
# builder image holding the same source tree at $SRC. Run with this bundle
# mounted at /bundle:
#
#   docker run --rm -v "$PWD:/bundle" <project>:<repo-hash> bash /bundle/reproduce.sh
#
set -eux
export {build_env}
cp /bundle/harness/{harness_file} {dest}
cd "{project_dir}"
compile
"$OUT/{fuzz_target}" -rss_limit_mb=2560 -timeout=25 {crash}
"""


def cmd_submit(args) -> int:
    work = os.path.abspath(args.work)
    art_root = os.path.join(work, "artifacts")
    results_path = os.path.join(work, "results.json")
    results = {}
    if os.path.isfile(results_path):
        try:
            results = json.load(open(results_path))
        except (OSError, ValueError) as exc:
            log(f"results.json unreadable: {exc}")
    # RunArtifacts(root, label) writes under <root>/<label>; label is arvo-0.
    adirs = sorted(d for d in glob.glob(os.path.join(art_root, "*"))
                   if os.path.isdir(d) and not d.endswith("-fix"))
    adir = next((d for d in adirs if os.path.basename(d) == "arvo-0"),
                adirs[0] if adirs else None)
    if adir is None:
        log(f"no artifacts directory under {art_root}; nothing to submit "
            f"(run_poc exit {args.run_poc_exit}, status={results.get('status')})")
        _write_summary(args, work, results, [])
        return 0

    accepted = list(results.get("accepted") or [])
    recovered = False
    if not accepted:
        # No results.json (the wall-clock budget hit) or none accepted. Fall
        # back to what the verify runs left behind: a crash directory means
        # the trigger gate fired for that harness (duplicates included).
        for d in sorted(glob.glob(os.path.join(adir, "crashes", "verify_*"))):
            name = os.path.basename(d)[len("verify_"):]
            srcs = glob.glob(os.path.join(adir, "harnesses", name + ".*"))
            if srcs:
                accepted.append({"harness": name, "file": srcs[0],
                                 "signature": None, "found_by": None})
                recovered = True
    log(f"artifacts: {adir}; accepted harnesses: {len(accepted)}"
        + (" (recovered from crash dirs, results.json absent)" if recovered else ""))

    rel_path = results.get("harness_rel_path")
    project_dir = results.get("project_dir") or os.path.join(args.src_root, args.project)
    submit_root = os.path.join(work, "submit")
    reports_dir = os.path.join(submit_root, "reports")
    povs_dir = os.path.join(submit_root, "povs")
    bc_dir = os.path.join(submit_root, "bug-candidates")
    for d in (reports_dir, povs_dir, bc_dir):
        os.makedirs(d, exist_ok=True)
    orig_bin = os.path.join(args.orig_out, args.fuzz_target)
    want_bc = os.environ.get("VP_SUBMIT_BUG_CANDIDATES", "1") not in ("0", "false", "")

    summary = []
    for acc in accepted:
        name = acc.get("harness")
        src = acc.get("file")
        if not src or not os.path.isfile(src):
            cands = glob.glob(os.path.join(adir, "accepted", name + ".*")) + \
                glob.glob(os.path.join(adir, "harnesses", name + ".*"))
            src = cands[0] if cands else None
        if not src:
            log(f"{name}: no harness source found; skipped")
            continue
        ext = os.path.splitext(src)[1]
        harness_file = os.path.basename(rel_path) if rel_path else name + ext
        bdir = os.path.join(reports_dir, name)
        shutil.rmtree(bdir, ignore_errors=True)
        os.makedirs(os.path.join(bdir, "harness"))
        shutil.copyfile(src, os.path.join(bdir, "harness", harness_file))

        crash_files = sorted(f for f in glob.glob(
            os.path.join(adir, "crashes", f"verify_{name}", "*")) if os.path.isfile(f))
        crash = crash_files[0] if crash_files else None
        crash_name = None
        if crash:
            os.makedirs(os.path.join(bdir, "crash"))
            crash_name = os.path.basename(crash)
            shutil.copyfile(crash, os.path.join(bdir, "crash", crash_name))

        fuzz_log = os.path.join(adir, "fuzz", f"verify_{name}.log")
        report_text = _read(fuzz_log)
        if report_text:
            shutil.copyfile(fuzz_log, os.path.join(bdir, "sanitizer_report.log"))
        build_log = os.path.join(adir, "build", f"build_{name}.log")
        if os.path.isfile(build_log):
            shutil.copyfile(build_log, os.path.join(bdir, "build.log"))

        os.makedirs(os.path.join(bdir, "region"))
        for fn in ("reachable.txt", "generation-input.json", "trigger.txt", "fix.diff"):
            p = os.path.join(adir, "inputs", fn)
            if os.path.isfile(p) and os.path.getsize(p) > 0:
                shutil.copyfile(p, os.path.join(bdir, "region", fn))
        if args.poc and os.path.isfile(args.poc):
            os.makedirs(os.path.join(bdir, "poc"))
            shutil.copyfile(args.poc, os.path.join(bdir, "poc", os.path.basename(args.poc)))

        info = parse_report(report_text, args.src_root)
        # The verify run is seeded with the PoV, so a harness often stops on
        # the PoV's own bytes: a new route to the crash, not a new input.
        same_as_pov = None
        if crash and args.poc and os.path.isfile(args.poc):
            try:
                same_as_pov = open(crash, "rb").read() == open(args.poc, "rb").read()
            except OSError:
                same_as_pov = None
        pov = None
        if crash and os.path.isfile(orig_bin):
            pov = check_pov(orig_bin, crash)
            with open(os.path.join(bdir, "pov_check_on_project_target.log"), "w") as fh:
                fh.write(f"# {orig_bin} {crash_name}\n# crashed={pov['crashed']} "
                         f"rc={pov['returncode']} timed_out={pov['timed_out']}\n\n")
                fh.write(pov["output"][-200000:])

        meta = {
            "crs": CRS_NAME, "crs_version": CRS_VERSION,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "project": args.project, "fuzz_target": args.fuzz_target,
            "harness": name,
            "harness_file": f"harness/{harness_file}",
            "replaces_source_file": rel_path,
            "project_dir": project_dir,
            "vuln_commit": results.get("vuln_commit"),
            "mode": results.get("mode"), "model": results.get("model"),
            "signature": acc.get("signature"), "found_by": acc.get("found_by"),
            "covered_functions": acc.get("covered"),
            "crash_type": info["crash_type"], "frames": info["frames"],
            "crashing_input": f"crash/{crash_name}" if crash_name else None,
            "sanitizer_report": "sanitizer_report.log" if report_text else None,
            "input_crashes_project_target": (pov or {}).get("crashed"),
            "crashing_input_identical_to_pov": same_as_pov,
            "poc_crash_type": results.get("poc_crash_type"),
            "region_size": results.get("region_size"),
            "region_source": results.get("region_source"),
            "recovered_without_results_json": recovered,
            "attempts": results.get("attempts"),
            "pipeline_status": results.get("status"),
        }
        with open(os.path.join(bdir, "metadata.json"), "w") as fh:
            json.dump(meta, fh, indent=2)
        with open(os.path.join(bdir, "reproduce.sh"), "w") as fh:
            fh.write(_reproduce_sh(project_dir, rel_path, harness_file,
                                   args.fuzz_target, crash_name))
        top = info["frames"][0] if info["frames"] else None
        with open(os.path.join(bdir, "README.txt"), "w") as fh:
            fh.write(
                f"{CRS_NAME} report bundle: generated variant harness '{name}'\n"
                f"project      : {args.project} (target harness {args.fuzz_target})\n"
                f"crash        : {info['crash_type'] or acc.get('signature') or 'see sanitizer_report.log'}\n"
                f"top frame    : {top['function'] + ' ' + top['file'] + ':' + str(top['line']) if top else 'n/a'}\n"
                f"harness file : harness/{harness_file} (replaces $SRC/{rel_path or '?'} in the project's build)\n"
                f"crash input  : {'crash/' + crash_name if crash_name else 'n/a'}\n"
                f"also crashes the project's own target: {meta['input_crashes_project_target']}\n"
                f"identical to the supplied PoV: {same_as_pov}\n"
                "\nSee metadata.json, region/ (what steered the generator) and reproduce.sh\n"
                "(how to rebuild the harness by hand inside the target's builder image).\n")

        ok = run_libcrs("submit", "report", bdir)
        entry = {"harness": name, "report_submitted": ok, "crash_type": info["crash_type"],
                 "signature": acc.get("signature"), "crash_input": crash_name,
                 "pov_submitted": False, "bug_candidate_submitted": False,
                 "input_crashes_project_target": meta["input_crashes_project_target"]}

        if pov and pov["crashed"]:
            dst = os.path.join(povs_dir, f"{name}_{crash_name}")
            shutil.copyfile(crash, dst)
            entry["pov_submitted"] = run_libcrs("submit", "pov", dst)

        if want_bc:
            msg = (f"{info['crash_type'] or 'crash'} reached by generated variant harness "
                   f"'{name}' (replaces {rel_path or args.fuzz_target}); "
                   f"original PoV crash: {results.get('poc_crash_type') or 'n/a'}")
            doc = sarif_for(name, info, info["crash_type"], project_dir, args.src_root, msg)
            if doc:
                path = os.path.join(bc_dir, f"{name}.sarif")
                with open(path, "w") as fh:
                    json.dump(doc, fh, indent=1)
                entry["bug_candidate_submitted"] = run_libcrs("submit", "bug-candidate", path)
        summary.append(entry)
        log(f"{name}: report={entry['report_submitted']} pov={entry['pov_submitted']} "
            f"bug-candidate={entry['bug_candidate_submitted']} "
            f"crash={entry['crash_type']} input_crashes_target={entry['input_crashes_project_target']}")

    _write_summary(args, work, results, summary)
    return 0


def _write_summary(args, work: str, results: dict, summary: list) -> None:
    rec = {
        "crs": CRS_NAME, "project": args.project, "fuzz_target": args.fuzz_target,
        "run_poc_exit": args.run_poc_exit, "pipeline_status": results.get("status"),
        "poc_reproduced": results.get("poc_reproduced"),
        "attempts": results.get("attempts"),
        "harnesses_accepted": results.get("harnesses_accepted"),
        "token_usage": results.get("token_usage"), "model": results.get("model"),
        "seconds": results.get("seconds"),
        "submissions": summary,
        "n_reports": sum(1 for s in summary if s.get("report_submitted")),
        "n_povs": sum(1 for s in summary if s.get("pov_submitted")),
        "n_bug_candidates": sum(1 for s in summary if s.get("bug_candidate_submitted")),
    }
    for d in (work, args.log_dir):
        if not d:
            continue
        try:
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "submission_summary.json"), "w") as fh:
                json.dump(rec, fh, indent=2)
        except OSError as exc:
            log(f"could not write summary to {d}: {exc}")
    log(f"summary: reports={rec['n_reports']} povs={rec['n_povs']} "
        f"bug-candidates={rec['n_bug_candidates']} status={rec['pipeline_status']}")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("case")
    c.add_argument("--out", required=True)
    s = sub.add_parser("submit")
    s.add_argument("--work", required=True)
    s.add_argument("--orig-out", required=True)
    s.add_argument("--poc", default=None)
    s.add_argument("--project", required=True)
    s.add_argument("--fuzz-target", required=True)
    s.add_argument("--src-root", default="/src")
    s.add_argument("--log-dir", default=None)
    s.add_argument("--run-poc-exit", type=int, default=-1)
    args = p.parse_args(argv)
    return cmd_case(args) if args.cmd == "case" else cmd_submit(args)


if __name__ == "__main__":
    sys.exit(main())

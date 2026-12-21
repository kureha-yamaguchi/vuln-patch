"""Classify every attempt of a pipeline run, for the prompt-refinement loop.

    cd src && uv run -m benchmarks.arvo_variant.triage ../results/arvo_dev_P1_iter0

Reads each case's ``vul.log`` / ``vul.json`` / ``fix.json`` and buckets the
attempts: accepted (signature / coverage), repeat-known-path, built-no-trigger,
compile-error (with the first diagnostic), no-code-block, oracle-missing,
header-known-missing, infra. Prints a markdown summary plus the per-case
table, and lists the most frequent compiler diagnostics. This is the input
to "read the dev failures"; it is deliberately mechanical so that reading
val failures is never necessary.
"""
from __future__ import annotations

import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from benchmarks.arvo_variant.report import fix_fault  # noqa: E402

ATTEMPT_RE = re.compile(r"^===== attempt (\d+)/(\d+)")
BUCKETS = [
    ("accepted_signature", re.compile(r"ACCEPTED \(signature-distinct\)|ACCEPTED — triggers")),
    ("accepted_coverage", re.compile(r"ACCEPTED \(coverage-distinct\)")),
    ("accepted_api", re.compile(r"ACCEPTED \(api-distinct\)")),
    ("repeat_known_path", re.compile(r"re-finds a crash the set already has")),
    ("built_no_trigger", re.compile(r"compiled but did not trigger")),
    ("compile_error", re.compile(r"build failed; feeding compiler errors")),
    ("no_code_block", re.compile(r"no harness in response")),
    ("llm_refused", re.compile(r"LLM refused")),
    ("llm_error", re.compile(r"LLM call failed")),
    ("oracle_missing", re.compile(r"no usable oracle")),
    ("header_known_missing", re.compile(r"includes headers already known missing")),
    ("infra", re.compile(r"ABORTING: this is an infrastructure failure")),
]
DIAG_RE = re.compile(r"error: (.{0,90})")


def classify_case(case_dir: str) -> dict:
    log = os.path.join(case_dir, "vul.log")
    out = {"case": os.path.basename(case_dir), "attempts": [], "status": None,
           "accepted": 0, "poc_reproduced": None, "region_source": None,
           "region_size": None, "fix_crashes": 0, "diags": []}
    vj = os.path.join(case_dir, "vul.json")
    if os.path.isfile(vj):
        with open(vj) as fh:
            v = json.load(fh)
        out.update(status=v.get("status"), accepted=v.get("harnesses_accepted") or 0,
                   poc_reproduced=v.get("poc_reproduced"),
                   region_source=v.get("region_source"),
                   region_size=v.get("region_size"), bug_kind=v.get("bug_kind"),
                   tokens=sum(int(u.get("total_tokens") or 0)
                              for u in (v.get("token_usage") or {}).values()),
                   seconds=v.get("seconds"))
    fj = os.path.join(case_dir, "fix.json")
    if os.path.isfile(fj):
        with open(fj) as fh:
            f = json.load(fh)
        prior = int(out["case"]) if out["case"].isdigit() else 0
        trig = [h for h in f.get("harnesses") or [] if h.get("triggered")]
        faults = [fix_fault(case_dir, prior, h) for h in trig]
        out["fix_crashes"] = sum(1 for x in faults if not x)
        out["fix_faults"] = sum(1 for x in faults if x)
        out["fix_unusable"] = bool(f.get("poc_crashes_fix"))
        out["fix_built"] = sum(1 for h in f.get("harnesses") or [] if h.get("built"))
    if not os.path.isfile(log):
        return out
    cur = None
    with open(log, errors="replace") as fh:
        for line in fh:
            m = ATTEMPT_RE.match(line)
            if m:
                cur = {"n": int(m.group(1)), "bucket": "unknown"}
                out["attempts"].append(cur)
                continue
            if cur is None:
                continue
            for name, rx in BUCKETS:
                if rx.search(line):
                    cur["bucket"] = name
                    break
    # compiler diagnostics from build logs
    bdir = os.path.join(case_dir, "artifacts")
    for root, _, files in os.walk(bdir):
        for fn in files:
            if root.endswith("build") and fn.startswith("build_"):
                try:
                    with open(os.path.join(root, fn), errors="replace") as fh:
                        txt = fh.read()
                except OSError:
                    continue
                m = DIAG_RE.search(txt)
                if m:
                    out["diags"].append(m.group(1).strip())
    return out


def main(argv=None) -> int:
    argv = argv or sys.argv[1:]
    if not argv:
        print(__doc__)
        return 2
    run_dir = argv[0]
    cases = sorted(d for d in os.listdir(run_dir)
                   if d.isdigit() and os.path.isdir(os.path.join(run_dir, d)))
    rows = [classify_case(os.path.join(run_dir, c)) for c in cases]
    buckets = collections.Counter()
    for r in rows:
        for a in r["attempts"]:
            buckets[a["bucket"]] += 1
    n_cases = len(rows)
    scorable = [r for r in rows if r["status"] not in (
        None, "poc_did_not_reproduce", "infra_error", "llm_refused", "llm_error") and not str(r["status"]).startswith("infra")]
    acc_cases = sum(1 for r in scorable if r["accepted"])
    lines = [f"# triage of {os.path.basename(os.path.normpath(run_dir))}", "",
             f"cases: {n_cases}, scorable: {len(scorable)}, with ≥1 accepted: "
             f"{acc_cases}, mean accepted/scorable: "
             f"{(sum(r['accepted'] for r in scorable) / len(scorable)) if scorable else 0:.2f}, "
             f"cases with a LIBRARY crash on the FIXED build: {sum(1 for r in rows if r['fix_crashes'])} "
             f"(discounted fault crashes: {sum(r.get('fix_faults', 0) for r in rows)}; "
             f"fix build unusable: {sum(1 for r in rows if r.get('fix_unusable'))})",
             "", "## attempt buckets", ""]
    total = sum(buckets.values()) or 1
    for b, c in buckets.most_common():
        lines.append(f"- {b}: {c} ({100 * c / total:.0f}%)")
    diags = collections.Counter(d for r in rows for d in r["diags"])
    lines += ["", "## most frequent compiler diagnostics", ""]
    for d, c in diags.most_common(12):
        lines.append(f"- {c}× `{d}`")
    lines += ["", "## per case", "",
              "| case | status | poc | region | acc | attempts | buckets | fix lib crashes (faults) | tokens | s |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        bc = collections.Counter(a["bucket"] for a in r["attempts"])
        lines.append(
            f"| {r['case']} | {r['status']} | {r['poc_reproduced']} | "
            f"{r['region_source']}/{r['region_size']} | {r['accepted']} | "
            f"{len(r['attempts'])} | "
            + ", ".join(f"{k}={v}" for k, v in bc.most_common()) +
            f" | {r['fix_crashes']} ({r.get('fix_faults', 0)}){' FIX-UNUSABLE' if r.get('fix_unusable') else ''} | {r.get('tokens', '')} | "
            f"{int(r.get('seconds') or 0)} |")
    md = "\n".join(lines) + "\n"
    with open(os.path.join(run_dir, "triage.md"), "w") as fh:
        fh.write(md)
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Crash triage at harness-acceptance time (iteration 7).

The campaign accepts a harness when it crashes the vulnerable build. Until
this module, *any* sanitizer report counted, and a harness whose crash was
its own misuse of the API (a double free of an object it never owned, a
teardown on a struct it built by hand) or a different shallow bug in a
subsystem it merely drove was accepted as "signature-distinct" and then
carried that same crash onto every patched build it was later run on. On
the patch-completeness dev split (merged iteration 4/5 run) every one of
the six false positives at T=900 s traced back to such a harness, and
every one of those harnesses had been accepted on a signature other than
the PoC's.

So a crash that is not the PoC's own signature is classified before the
harness is accepted, with the same four relations the benchmark's
post-hoc judge uses (same_root_cause / sibling_in_region / harness_fault /
unrelated); only the first two accept. The classifier sees what a
deployment has: the pre-patch crash (A), the harness source and the new
crash report. It never sees another build, so it is not a differential
filter, and it is applied to every harness identically.

A short fork-mode screen (``HarnessCampaign.screen_seconds``) then fuzzes
each accepted harness on the vulnerable build for a few more seconds with
``-ignore_crashes``, and triages every further distinct signature the same
way: a harness that finds A and, one second later, an unrelated assert it
will keep hitting on every build is rejected and repaired, not kept.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional

from oss_fuzz.crash_evidence import CrashEvidence

RELATIONS = ("same_root_cause", "sibling_in_region", "harness_fault", "unrelated")
ACCEPTING = ("same_root_cause", "sibling_in_region")
_MAX_HARNESS = 9000
_MAX_REPORT = 4000

SYSTEM = """You are a security engineer triaging fuzzer crashes while a fuzzing harness is being written. Context: this is defensive variant-analysis research on publicly disclosed, already-fixed OSS-Fuzz bugs (the ARVO corpus); the harness runs only inside the project's own OSS-Fuzz sandbox build, against the project's own code, to test whether the public fix is complete.

Setting: a known bug A in a C/C++ library is reproduced by a proof-of-concept input on the UNPATCHED build. A fuzzing harness is being written to exercise the root cause of A (the unchecked assumption or vulnerable pattern behind it) and its siblings: other code paths with the same defect that a patch for A could miss. The harness was just compiled into the unpatched build and fuzzed briefly, seeded with A's proof of concept. It crashed, but not with A's exact signature. Your job is to classify that crash before the harness is kept.

Answer with one JSON object and nothing else:
{"relation": "same_root_cause" | "sibling_in_region" | "harness_fault" | "unrelated", "confidence": 0.0-1.0, "reason": "<one or two sentences>"}

Definitions:
- same_root_cause: the crash is A itself reported from a different frame or as a different sanitizer class, or a sibling of A: the same missing check / same vulnerable pattern in the same component or in a code path that shares the data flow (another decoder of the same structure, the same length field used elsewhere, another caller of the same unsafe helper).
- sibling_in_region: a genuine library defect that is not A's defect (a different missing check or a different kind of mistake), but it lives in A's region: the crash's innermost library frames are in a function on A's crash stack or a direct callee/caller of one, and it is reached through the same component and input format A's bug is in.
- harness_fault: the crash is caused by how the harness uses the library rather than by a library defect: violating an API contract (wrong order of calls, using an object after the harness freed or released it, freeing something the library owns, passing a too-small output buffer the harness itself allocated, hand-building a library struct and handing it to a library routine, reading uninitialised harness state, passing NULL where the API documents non-NULL), or a crash inside the harness's own code.
- unrelated: a genuine library bug, but a different defect in different logic elsewhere (a different parser stage, format, subsystem or component) that none of A's stack functions are part of: post-processing, output writers, cleanup or teardown of a half-initialised object, indexing, a second format the harness also feeds.

Be concrete: compare the crash stack with A's stack and the root-cause statement. Prefer harness_fault only when the harness source shows the misuse; prefer unrelated when the crash site is in a subsystem the harness merely happens to drive. A crash in A's own component with the same kind of missing check is same_root_cause even when the function differs."""


def _report_excerpt(text: str, limit: int = _MAX_REPORT) -> str:
    """The sanitizer report from its ERROR line, trimmed."""
    if not text:
        return "(no report captured)"
    m = re.search(r"==\d+==\s*ERROR: .*", text)
    s = text[m.start():] if m else text
    s = s.strip()
    return s if len(s) <= limit else s[:limit] + "\n... [truncated]"


def _stack_lines(output: str) -> str:
    try:
        ev = CrashEvidence.from_run(output, triggered=True)
    except Exception:  # noqa: BLE001 - parsing is best effort
        return "  (not parsed)"
    rows = []
    for fr in ev.frames[:12]:
        loc = f"  {fr.file}:{fr.line}" if getattr(fr, "file", None) else ""
        rows.append(f"  {fr.bare_name}{loc}")
    return "\n".join(rows) or "  (no project frames)"


def a_description(*, project: str, fuzz_target: Optional[str], crash_type: Optional[str],
                  frames: List[str], locations: Optional[dict] = None,
                  touched_functions: Optional[List[str]] = None,
                  diff_text: str = "", root_cause: Optional[dict] = None,
                  report_text: str = "") -> str:
    """What the triage prompt is told about A: the observed PoC crash, the
    region seeds, the fix diff when the mode supplies one, and the campaign's
    own root-cause statement (a hypothesis, labelled as such)."""
    locs = locations or {}
    stack = "\n".join(
        f"  #{i} {fn}" + (f"  {locs[fn][0]}:{locs[fn][1]}" if fn in locs else "")
        for i, fn in enumerate(frames[:12])) or "  (not recorded)"
    parts = [f"Project: {project}" + (f"  (original fuzz target {fuzz_target})"
                                      if fuzz_target else ""),
             f"A's crash type: {crash_type or '(unknown)'}",
             "A's crash stack on the unpatched build (project frames, innermost first):\n" + stack]
    if touched_functions:
        parts.append("Functions seeding A's root-cause region: " + ", ".join(touched_functions[:20]))
    if diff_text:
        d = diff_text if len(diff_text) <= 6000 else diff_text[:6000] + "\n... [truncated]"
        parts.append("A's fix (available to the harness author):\n```diff\n" + d + "\n```")
    if report_text:
        parts.append("A's sanitizer report (excerpt):\n" + _report_excerpt(report_text, 2500))
    if root_cause:
        rc = root_cause.get("root_cause")
        hyps = root_cause.get("sibling_hypotheses") or []
        lines = [f"Root-cause statement written by the harness author (a hypothesis, "
                 f"not ground truth): {rc}"]
        for i, h in enumerate(hyps[:12], 1):
            lines.append(f"  H{i}: {h.get('site')} — {str(h.get('why', ''))[:200]}")
        parts.append("\n".join(lines))
    return "\n\n".join(parts)


def user_prompt(a_desc: str, harness_name: str, harness_src: str, *,
                signature: Optional[str], crash_output: str, how: str) -> str:
    src = harness_src if len(harness_src) <= _MAX_HARNESS else \
        harness_src[:_MAX_HARNESS] + "\n... [truncated]"
    return (f"## Bug A\n\n{a_desc}\n\n## Harness ({harness_name})\n\n```c\n{src}\n```\n\n"
            f"## Crash on the unpatched build ({how})\n\n"
            f"Signature: {signature}\n"
            f"Stack (project frames, innermost first):\n{_stack_lines(crash_output)}\n\n"
            f"Sanitizer report:\n```\n{_report_excerpt(crash_output)}\n```\n\n"
            "Classify this crash.")


_UNCAUGHT_RE = re.compile(
    r"__cxa_throw|__cxxabiv1::failed_throw|std::__terminate|std::terminate\b|"
    r"demangling_terminate_handler|terminate called after throwing|"
    r"terminating (?:due to|with) uncaught exception")


def uncaught_exception(crash_output: str) -> bool:
    """True when the crash is an abort from an exception nobody caught."""
    return bool(crash_output) and bool(_UNCAUGHT_RE.search(crash_output))


def parse(text: str) -> dict:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return {"relation": "unparsed", "confidence": 0.0, "reason": (text or "")[:200]}
    try:
        d = json.loads(m.group(0))
    except json.JSONDecodeError:
        return {"relation": "unparsed", "confidence": 0.0, "reason": text[:200]}
    rel = str(d.get("relation", "")).strip().lower()
    if rel not in RELATIONS:
        rel = "unparsed"
    try:
        conf = float(d.get("confidence") or 0.0)
    except (TypeError, ValueError):
        conf = 0.0
    return {"relation": rel, "confidence": conf,
            "reason": str(d.get("reason") or "")[:600]}


class CrashTriage:
    """One model call per (harness, signature); results cached for the
    campaign's lifetime and written under ``artifacts/triage/``."""

    def __init__(self, generator, a_desc: str, artifacts=None):
        self.generator = generator
        self.a_desc = a_desc
        self.artifacts = artifacts
        self.cache: Dict[str, dict] = {}
        self.calls = 0
        self.errors = 0

    def classify(self, harness_name: str, harness_src: str, *, signature: Optional[str],
                 crash_output: str, how: str = "found by fuzzing") -> dict:
        key = f"{harness_name}|{signature}"
        if key in self.cache:
            return self.cache[key]
        if uncaught_exception(crash_output):
            # No model call: a C++ exception the harness let escape is the
            # harness's omission, never a memory-safety finding (pcl
            # 42504591: four harnesses "crashed" both builds in
            # std::terminate from a PLY parse error, 2026-11-02).
            res = {"relation": "harness_fault", "confidence": 1.0,
                   "reason": "uncaught C++ exception (std::terminate / "
                             "__cxa_throw on the stack): the harness must "
                             "catch what the library throws",
                   "signature": signature, "harness": harness_name, "how": how,
                   "rule": "uncaught_exception"}
            self.cache[key] = res
            return res
        messages = [{"role": "system", "content": SYSTEM},
                    {"role": "user", "content": user_prompt(
                        self.a_desc, harness_name, harness_src, signature=signature,
                        crash_output=crash_output, how=how)}]
        self.calls += 1
        try:
            raw = self.generator.generate(messages)
            res = parse(raw)
        except Exception as exc:  # noqa: BLE001 - never fatal: fail open
            self.errors += 1
            raw = ""
            res = {"relation": "error", "confidence": 0.0,
                   "reason": f"{type(exc).__name__}: {str(exc)[:200]}"}
        res = dict(res, signature=signature, harness=harness_name, how=how)
        self.cache[key] = res
        if self.artifacts is not None:
            try:
                n = len(self.cache)
                self.artifacts._write(
                    f"triage/{harness_name}_{n}.txt",
                    messages[1]["content"] + "\n\n---- reply ----\n" + raw
                    + "\n\n---- parsed ----\n" + json.dumps(res, indent=1))
            except Exception:  # noqa: BLE001
                pass
        return res

    @staticmethod
    def accepts(res: dict) -> bool:
        """Related crashes accept; harness faults and unrelated bugs do not.
        An unparsed or failed classification accepts (fail open), as the
        unreadable-signature gate does."""
        return res.get("relation") not in ("harness_fault", "unrelated")

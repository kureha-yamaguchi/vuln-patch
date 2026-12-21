"""Generate → build → verify loop for libFuzzer harnesses.

Compact C-side analogue of the Java HarnessCampaign: keep asking the LLM for a
harness, build it against the *vulnerable* checkout, and accept it only if it
actually crashes there (the trigger gate). On a build failure we feed the
compiler stderr back for repair; on a compile-but-no-crash we re-steer via the
prompt factory toward an uncovered part of the root-cause region. Acceptance =
"compiles AND triggers on the vulnerable build", exactly as in the Java flow,
AND finds a crash the set does not already have — see the distinct-finding gate
in ``run``, without which ``target_successes`` counts harnesses rather than
findings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from oss_fuzz.bugclass import BugClass, ORACLE_HARNESS
from variant import UNCOVERED_HEADING
from oss_fuzz.fixfault import harness_functions
from oss_fuzz.ossfuzz import (OssFuzz, Checkout, HarnessPlacement, RunOutcome,
                              included_paths, missing_includes)

_FENCE_RE = re.compile(r"```(?:c|cc|cpp|c\+\+)?\s*\n(.*?)```", re.DOTALL)

# A tagged alarm and a way to stop. Both are required of a semantic harness:
# the tag makes the finding attributable, the abort makes it observable.
_ORACLE_TAG_RE = re.compile(r"\[oracle:\s*([A-Za-z0-9_.\-]{1,48})\s*\]")
_ABORT_RE = re.compile(r"\b(?:std::)?(?:abort|__builtin_trap|_Exit)\s*\(")


def oracle_tag_missing(source: str) -> Optional[str]:
    """Why this harness cannot report a semantic finding, or None if it can.

    Only applied to bugs whose oracle must come from the harness. Checking the
    source is worth doing *before* the build because the alternative is a full
    Docker compile plus a verify run to discover the same thing — and the
    verdict is indistinguishable from an honest miss ("compiled but did not
    trigger"), so the campaign would keep re-steering a harness that was
    structurally incapable of ever firing.

    Deliberately shallow: it asks whether an alarm exists and can stop the
    process, not whether the relation behind it is true. Nothing here can
    establish that — which is why harness-oracle findings are reported as
    claims needing triage rather than as confirmed siblings.
    """
    if not _ORACLE_TAG_RE.search(source):
        return ("no tagged oracle alarm — this bug does not crash, so a "
                "harness with no check of its own can never fail")
    if not _ABORT_RE.search(source):
        return ("the oracle alarm never stops the process — printing a "
                "mismatch and returning 0 leaves libFuzzer thinking the input "
                "was fine")
    return None


@dataclass
class GenResult:
    harness_name: str
    source: str
    ext: str
    signature: Optional[str] = None
    covered: List[str] = field(default_factory=list)
    # Which oracle actually fired on the vulnerable build (bugclass.ORACLE_*).
    # Not always the one the bug class predicted: a harness aimed at a
    # wrong-value bug that trips ASan found a memory bug instead — a real
    # finding, but not evidence about this fix's completeness.
    found_by: Optional[str] = None
    # What made this harness worth keeping: 'signature' (a crash the set did
    # not have), 'coverage' (the known crash, reached through region
    # functions no accepted harness had entered) or 'api' (the known crash,
    # from a harness that calls project functions no accepted harness
    # calls). See the gate in run().
    distinct_by: str = "signature"
    # Project functions the harness source calls (names resolved against the
    # code index, minus the harness's own helpers). The measurement behind
    # 'api'-distinctness and the "already used" list the next prompt sees.
    api: List[str] = field(default_factory=list)


@dataclass
class CampaignResult:
    successful: List[GenResult] = field(default_factory=list)
    attempts: int = 0
    target_successes: int = 5
    # Functions reached by harnesses that triggered but were NOT accepted (they
    # re-found a crash the set already had). They are not evidence, but they are
    # coverage: the region they walked is ground the next harness should not
    # spend itself on again, which is the entire purpose of the covered list.
    also_covered: List[str] = field(default_factory=list)
    # Set when the campaign stopped because the build environment could not
    # build ANY harness (see ossfuzz._infra_error). Distinguishes "the method
    # found nothing" from "the run never got off the ground".
    infra_error: Optional[str] = None
    # LLM calls that returned a safety refusal / raised, per attempt. A case
    # that produced no harness only because every call was refused is
    # reported as such (`llm_refused`), not as a miss of the method.
    llm_refusals: int = 0
    llm_errors: int = 0
    # Refusals that a same-attempt retry (research framing restated) then
    # got past. Not failures of the attempt; reported so the rate is visible.
    llm_refusal_retries: int = 0
    # Iteration 7: harnesses that crashed the vulnerable build but were sent
    # back because the crash was classified as the harness's own fault or as
    # an unrelated bug (see oss_fuzz.triage), at the trigger gate and in the
    # post-acceptance screen respectively.
    triage_rejected: Dict[str, int] = field(default_factory=dict)
    screen_rejected: Dict[str, int] = field(default_factory=dict)
    triage_calls: int = 0

    @property
    def achieved(self) -> int:
        return len(self.successful)

    @property
    def converged(self) -> bool:
        return self.achieved >= self.target_successes

    @property
    def signatures(self) -> List[str]:
        """The distinct crashes the set has found, in acceptance order.

        De-duplicated: since 2026-10-29 a harness may be accepted as
        coverage-distinct while re-finding a known signature (see run()), so
        ``achieved`` counts harnesses and this list counts crashes.
        It is also the steering input, so duplicates here would tell the model
        the same ground twice and inflate what looks covered.
        """
        out: List[str] = []
        for g in self.successful:
            if g.signature and g.signature not in out:
                out.append(g.signature)
        return out

    @property
    def api_used(self) -> List[str]:
        """Project functions some accepted harness calls, first-use order."""
        out: List[str] = []
        for g in self.successful:
            for name in g.api:
                if name not in out:
                    out.append(name)
        return out

    @property
    def covered(self) -> List[str]:
        """Every root-cause-region function the set has demonstrably entered.

        This was the steering half that never worked: ``GenResult.covered`` was
        declared and never assigned, so this list was always empty, and the
        variant-analysis block's "functions covered / uncovered functions to
        steer toward" section never rendered on a single C/C++ run. The campaign
        steered on crash signatures alone while the prompt described a coverage
        map of the neighbourhood that nothing was measuring.
        """
        out: List[str] = []
        seen: set = set()
        for name in ([n for g in self.successful for n in g.covered]
                     + self.also_covered):
            if name not in seen:
                seen.add(name)
                out.append(name)
        return out


_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_NOT_API = {"LLVMFuzzerTestOneInput", "LLVMFuzzerInitialize", "main",
            "if", "for", "while", "switch", "return", "sizeof", "defined"}


def api_calls(source: str, project_api) -> List[str]:
    """Project functions ``source`` calls, in first-call order.

    An identifier followed by ``(`` that names a function the code index
    defines outside the project's fuzz targets, minus the functions the
    harness itself defines. Static, so it says which routes the harness
    opens, not which it executed — on the vulnerable build the PoC seed ends
    every run at the known crash, so execution past that point is not
    observable there (see the 'api' gate in HarnessCampaign.run).
    """
    if not project_api:
        return []
    own = harness_functions(source)
    out: List[str] = []
    for m in _CALL_RE.finditer(source):
        n = m.group(1)
        if n in _NOT_API or n in out or n.lower() in own:
            continue
        if n in project_api:
            out.append(n)
    return out


PLAIN_SYSTEM = ("You are an expert C/C++ engineer writing libFuzzer harnesses "
                "for OSS-Fuzz. You output exactly one self-contained fuzz "
                "target and nothing else.")
CRASH_BLOCK_PREFIX = "The ORIGINAL bug"


def _plain_system(messages: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """The conversation with its system message reduced to PLAIN_SYSTEM."""
    out = [dict(m) for m in messages]
    had = False
    for m in out:
        if m.get("role") == "system":
            m["content"], had = PLAIN_SYSTEM, True
    if not had:
        out.insert(0, {"role": "system", "content": PLAIN_SYSTEM})
    return out


def _without_crash_block(messages: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """The conversation with the crash-report paragraph removed from the
    first user turn (paragraphs are the prompt builder's double-newline
    joined sections)."""
    out = [dict(m) for m in messages]
    for m in out:
        if m.get("role") == "user":
            paras = m["content"].split("\n\n")
            m["content"] = "\n\n".join(
                p for p in paras if not p.startswith(CRASH_BLOCK_PREFIX))
            break
    return out


def _without_steer_list(messages: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """The conversation with the 'not yet exercised' function list removed
    from the first user turn. Last rung of the refusal ladder: the 2026-11-01
    ablation found that list (then fifty-odd labelled entries) was what the
    classifier objected to, and the capped plain rendering now in place was
    still refused 1/3 on the gdal prompt; without the list the prompt keeps
    the hypotheses, which carry the plan anyway."""
    out = [dict(m) for m in messages]
    for m in out:
        if m.get("role") == "user":
            m["content"] = re.sub(
                r"\n" + re.escape(UNCOVERED_HEADING) + r"\n(?:- .*\n?)+"
                r"(?:\(\+\d+ more in the reachable region above\.\)\n?)?",
                "\n", m["content"], count=1)
            break
    return out


def _with_api_used(messages: List[Dict[str, str]],
                   used: List[str]) -> List[Dict[str, str]]:
    """Append the set's API-usage list to the task description."""
    block = (
        "\n\nPROJECT FUNCTIONS THE ACCEPTED HARNESSES ALREADY CALL: "
        + ", ".join(used[:40]) + (", ..." if len(used) > 40 else "")
        + ". A new harness that re-finds a known crash is kept only if it "
        "calls at least one project function NOT in this list — pick it from "
        "the 'not yet exercised' list or from another public "
        "entry point into the same region, and make it a real route, not a "
        "decorative extra call.")
    out = [dict(m) for m in messages]
    for m in reversed(out):
        if m.get("role") == "user":
            m["content"] = m["content"] + block
            break
    return out


def extract_source(llm_response: str) -> Optional[str]:
    """Pull the single fenced code block out of the model reply."""
    m = _FENCE_RE.search(llm_response)
    if m:
        return m.group(1).strip()
    # No fence: accept the raw reply if it looks like a harness.
    if "LLVMFuzzerTestOneInput" in llm_response:
        return llm_response.strip()
    return None


class HarnessCampaign:
    def __init__(self, generator, oss_fuzz: OssFuzz, project: str,
                 vuln_checkout: Checkout, sanitizer: str, ext: str,
                 placement: Optional[HarnessPlacement] = None,
                 target_successes: int = 5, max_attempts: int = 30,
                 verify_seconds: int = 60,
                 bug_class: Optional[BugClass] = None,
                 artifacts=None,
                 seeds: Optional[str] = None,
                 project_api=None,
                 triage=None,
                 poc_signature: Optional[str] = None,
                 screen_seconds: int = 0):
        self.generator = generator
        # oss_fuzz.triage.CrashTriage or None. With one, a trigger-gate crash
        # whose signature is not the PoC's is classified before the harness
        # is accepted, and each accepted harness is screened for
        # ``screen_seconds`` more in fork mode on the vulnerable build.
        self.triage = triage
        self.poc_signature = poc_signature
        self.screen_seconds = int(screen_seconds or 0)
        # Names of the functions the project defines (code index, fuzz
        # targets excluded). Empty disables the 'api' second chance.
        self.project_api = set(project_api or ())
        self.of = oss_fuzz
        self.project = project
        self.vuln = vuln_checkout
        self.sanitizer = sanitizer
        self.ext = ext
        # How the harness gets compiled (crib / overwrite). None keeps the crib
        # default so a caller that predates placements still works.
        self.placement = placement
        self.target_successes = target_successes
        self.max_attempts = max_attempts
        self.verify_seconds = verify_seconds
        # None keeps the pre-split behaviour: assume a sanitizer is the oracle,
        # gate on "it crashed", require nothing of the harness's own checks.
        self.bug_class = bug_class
        # artifacts.RunArtifacts, or None. Records the prompt and the harness
        # for EVERY attempt, not just accepted ones: a campaign that spends 30
        # attempts and accepts nothing is the case most in need of explaining,
        # and it is exactly the case that leaves nothing behind otherwise.
        self.artifacts = artifacts
        # Directory of starting inputs for the trigger gate (the recorded PoC,
        # when --reproducer supplied one). A fresh copy per run — see
        # OssFuzz.run_fuzzer — so no harness's verdict depends on another's.
        self.seeds = seeds
        # The stock-build question is asked at most once per campaign; see run().
        self._stock_checked = False
        # Header paths the compiler has already failed to find in this project.
        # Facts, not guesses — and they do not become true on a later attempt.
        self.missing_headers: List[str] = []

    def _missing_header_note(self) -> str:
        """Every header this project has been shown not to have, restated.

        Accumulated across the campaign rather than left to the last compiler
        error, because that error is all the model was ever shown: the 20260812
        run watched libxaac re-include the same three headers across 30
        attempts, each time being told about only the most recent one.
        """
        if not self.missing_headers:
            return ""
        return ("\n\nThese header paths do NOT exist in this project's include "
                "path — the compiler has already looked for each one. Do not "
                "include any of them again:\n"
                + "\n".join(f"  {h}" for h in self.missing_headers))

    def _generate(self, messages, result: CampaignResult) -> str:
        """One model call; a safety refusal is retried on reworded prompts.

        Refusals (`category='cyber'`) cluster on a few projects and are
        near-deterministic for an exact prompt but flip on small edits
        (2026-10-30 ablation, 5 samples each: openh264 42479382's prompt
        refused 5/5; the same prompt with a plain, non-"security" system
        message 0/5; without the crash-report block 0/5; libexif 42500232
        0/5 as recorded but 5/5 without the reference harness). Restating
        the research framing in the user turn (iteration 2's first retry)
        was refused 14/14. So the fallbacks REMOVE wording rather than add
        it: first the system message is reduced to the plain engineering
        one, then the crash-report block is dropped as well (the function
        excerpts still name the crash). Only a refusal that survives both
        counts against the attempt.
        """
        variants = ((None, messages),
                    ("plain system message", _plain_system(messages)),
                    ("plain system message and no crash-report block",
                     _without_crash_block(_plain_system(messages))),
                    ("plain system message, no crash-report block and no "
                     "'not yet exercised' list",
                     _without_steer_list(
                         _without_crash_block(_plain_system(messages)))))
        last: Optional[Exception] = None
        for label, msgs in variants:
            if label:
                print(f"  refused; retrying with {label}")
                result.llm_refusal_retries += 1
            try:
                return self.generator.generate(msgs)
            except Exception as exc:
                if type(exc).__name__ != "LLMRefusal":
                    raise
                last = exc
        assert last is not None
        raise last

    # -- iteration 7: crash triage at the gate and a fork-mode screen ------
    def _reject_text(self, res: dict, where: str) -> str:
        rel = res.get("relation")
        reason = res.get("reason") or ""
        sig = res.get("signature")
        if rel == "harness_fault":
            return (f"That harness crashed the vulnerable build {where}, but the "
                    f"crash [{sig}] is the harness's own fault, not a library "
                    f"defect: {reason} A crash the harness causes by misusing "
                    "the API proves nothing about the bug and will recur on "
                    "every build. Fix the misuse (call order, ownership, "
                    "buffer sizes, initialisation), keep the route into the "
                    "region, and re-output the complete file as one code block.")
        return (f"That harness crashed the vulnerable build {where}, but the "
                f"crash [{sig}] is an unrelated bug: {reason} It is in logic "
                "the harness merely drives on the way, not the root cause "
                "this set is built around, and it would be found on any "
                "build. Steer the harness away from that path (do not drive "
                "that stage, format or teardown; return early before it, or "
                "constrain the input shape) so its crashes come from the "
                "region's unchecked assumption, and re-output the complete "
                "file as one code block.")

    def _triage_gate(self, name: str, source: str, outcome, result) -> Optional[str]:
        """Classify a trigger-gate crash that is not the PoC's own signature.
        Returns repair text when the harness is sent back, else None."""
        if outcome.signature and self.poc_signature and \
                outcome.signature == self.poc_signature:
            return None
        res = self.triage.classify(name, source, signature=outcome.signature,
                                   crash_output=outcome.combined,
                                   how=f"found by fuzzing within {self.verify_seconds}s, "
                                       "seeded with A's proof of concept")
        result.triage_calls += 1
        rel = res.get("relation")
        print(f"  triage: [{outcome.signature}] -> {rel} "
              f"({res.get('confidence', 0):.2f}): {str(res.get('reason', ''))[:160]}")
        if self.triage.accepts(res):
            return None
        result.triage_rejected[rel] = result.triage_rejected.get(rel, 0) + 1
        print(f"  not accepted: the crash is {rel}; feeding the triage back")
        return self._reject_text(res, "at the trigger gate")

    def _screen(self, name: str, source: str, outcome, result) -> Optional[str]:
        """Fuzz an about-to-be-accepted harness a little longer on the
        vulnerable build without stopping at crashes, and triage every further
        distinct signature. A harness whose second crash, seconds in, is its
        own fault or an unrelated bug would carry that crash onto every patched
        build it is later run on."""
        runner = getattr(self.of, "run_fuzzer_continuous", None)
        if runner is None:
            return None
        run_name = (self.placement.runtime_name(name) if self.placement else name)
        try:
            cont = runner(self.project, run_name, self.screen_seconds, self.sanitizer,
                          bug_class=self.bug_class, log_tag=f"screen_{name}",
                          seeds=self.seeds, max_crashes=6)
        except Exception as exc:  # noqa: BLE001 - the screen is advisory
            print(f"  screen skipped: {type(exc).__name__}: {str(exc)[:120]}")
            return None
        known = {outcome.signature, self.poc_signature}
        others = [c for c in cont.crashes if c.signature not in known]
        print(f"  screen: {self.screen_seconds}s fork-mode run found "
              f"{len(cont.crashes)} distinct crash(es), {len(others)} beyond the "
              f"gate's and the PoC's")
        for c in others:
            res = self.triage.classify(name, source, signature=c.signature,
                                       crash_output=c.combined,
                                       how=f"found by fuzzing, {c.elapsed:.0f}s into a "
                                           f"{self.screen_seconds}s fork-mode screen run")
            result.triage_calls += 1
            rel = res.get("relation")
            print(f"  screen triage: [{c.signature}] at {c.elapsed:.0f}s -> {rel} "
                  f"({res.get('confidence', 0):.2f}): {str(res.get('reason', ''))[:160]}")
            if not self.triage.accepts(res):
                result.screen_rejected[rel] = result.screen_rejected.get(rel, 0) + 1
                print(f"  not accepted: a crash it will keep hitting is {rel}; "
                      "feeding the triage back")
                return self._reject_text(
                    res, f"{c.elapsed:.0f}s into a longer run (besides the crash "
                         "it was accepted for)")
        return None

    def run(self, prompt_factory: Callable[[List[str], List[str]],
                                           List[Dict[str, str]]]) -> CampaignResult:
        result = CampaignResult(target_successes=self.target_successes)
        messages = prompt_factory([], [])
        repair_context: Optional[str] = None
        consecutive_llm_failures = 0

        while result.achieved < self.target_successes and \
                result.attempts < self.max_attempts:
            result.attempts += 1
            n = result.attempts
            print(f"\n===== attempt {n}/{self.max_attempts} "
                  f"({result.achieved}/{self.target_successes} accepted) =====")

            if repair_context:
                messages = messages + [{"role": "user", "content": repair_context}]
                repair_context = None
            else:
                messages = prompt_factory(result.covered, result.signatures)
                if result.api_used:
                    messages = _with_api_used(messages, result.api_used)

            if self.artifacts is not None:
                self.artifacts.record_prompt(n, messages)

            try:
                raw = self._generate(messages, result)
            except Exception as exc:  # refusal or transport failure
                refused = type(exc).__name__ == "LLMRefusal"
                if refused:
                    result.llm_refusals += 1
                else:
                    result.llm_errors += 1
                consecutive_llm_failures += 1
                print(f"  LLM {'refused' if refused else 'call failed'}: "
                      f"{str(exc)[:200]}")
                if consecutive_llm_failures >= 4:
                    print("  four consecutive LLM failures; stopping the "
                          "campaign for this case")
                    break
                # A fresh prompt (not a repair turn) for the next attempt.
                repair_context = None
                continue
            consecutive_llm_failures = 0
            source = extract_source(raw)
            if not source:
                print("  no harness in response; retrying")
                repair_context = ("Your reply had no code block. Output ONLY a "
                                  "single fenced code block with the complete "
                                  "LLVMFuzzerTestOneInput translation unit.")
                continue

            # Kept before the pre-build gates below, so a harness they reject
            # still leaves a file behind: those rejections print a one-line
            # reason, and the harness is what the reason is about.
            name = f"vp_harness_{n}"
            if self.artifacts is not None:
                self.artifacts.record_harness(name, self.ext, source)

            # Semantic gate, before the build: a harness for a non-crashing bug
            # must carry an alarm that can fire, or the whole attempt is spent
            # proving nothing. Costs a string search; saves a Docker build and
            # a verify run per bad harness.
            if self.bug_class and self.bug_class.needs_harness_oracle:
                why = oracle_tag_missing(source)
                if why is not None:
                    print(f"  no usable oracle: {why}")
                    repair_context = (
                        "Your harness cannot fail: " + why + ".\n"
                        "This bug does not crash — no sanitizer will report a "
                        "sibling of it. Add a check comparing two values you "
                        "obtained from real library calls, report it as "
                        '`fprintf(stderr, "[oracle:<short-id>] <what '
                        'disagreed>\\n"); abort();`, and only compare after '
                        "confirming the library accepted the input. Re-output "
                        "the complete file as one code block.")
                    continue

            # A header the compiler has already failed to find will not be
            # found on a later attempt either, so this is a build we know the
            # answer to. Worth checking because the model does come back with
            # the same path: libxaac's campaign spent four separate Docker
            # builds rediscovering that 'ixheaace.h' is not there.
            reused = [h for h in included_paths(source)
                      if h in self.missing_headers]
            if reused:
                print(f"  includes headers already known missing: "
                      f"{', '.join(reused)}")
                repair_context = (
                    "Your harness includes a header this project does not have, "
                    "which the compiler already told you on an earlier attempt. "
                    "Re-output the complete file as one code block, reaching "
                    "what you need through the known-good includes above."
                    + self._missing_header_note())
                continue

            out_bin = self.of.build_harness(
                self.project, self.vuln, name, source, self.ext, self.sanitizer,
                placement=self.placement)
            if out_bin is None:
                infra = getattr(self.of, "last_build_infra_error", None)
                if infra:
                    # No compiler ran, so there is nothing to repair. Retrying
                    # would just spend the remaining attempts identically.
                    result.infra_error = infra
                    print(f"  ABORTING: this is an infrastructure failure, not "
                          f"a harness problem:\n    {infra}")
                    break
                # Read before the stock build below, which overwrites it.
                stderr = getattr(self.of, "last_build_stderr", "") or ""
                # The diagnostics can look like a harness bug and still not be
                # one: the tree may not build at all. Ask the project's own
                # build, once, on the first failure — the answer cannot change
                # across attempts, and getting it wrong costs every remaining
                # attempt (the 20260811 run: 15/15 on two projects).
                if (not self._stock_checked
                        and not getattr(self.of, "last_build_harness_at_fault", False)):
                    # When the diagnostics are in the harness file itself the
                    # tree built up to it; a stock build would only re-run a
                    # build.sh that is not idempotent (harfbuzz, imagemagick:
                    # 2026-10-31) and poison or fail the next attempt.
                    self._stock_checked = True
                    stock = self.of.stock_build_error(
                        self.project, self.vuln, self.sanitizer)
                    if stock:
                        result.infra_error = stock
                        print(f"  ABORTING: this is an infrastructure failure, "
                              f"not a harness problem:\n    {stock}")
                        break
                for h in missing_includes(stderr):
                    if h not in self.missing_headers:
                        self.missing_headers.append(h)
                print("  build failed; feeding compiler errors back")
                repair_context = (
                    "Your harness did not compile. Fix it and re-output the "
                    "complete file as one code block. Compiler errors:\n"
                    + stderr[-1500:] + self._missing_header_note())
                continue

            # Trigger gate: must crash the vulnerable build. Under the overwrite
            # placement the binary carries the replaced harness's name, not ours.
            run_name = (self.placement.runtime_name(name) if self.placement
                        else name)
            outcome = self.of.run_fuzzer(
                self.project, run_name, self.verify_seconds, self.sanitizer,
                bug_class=self.bug_class, log_tag=f"verify_{name}",
                seeds=self.seeds)
            distinct_by = "signature"
            if outcome.triggered and outcome.signature in result.signatures:
                # Distinct-finding gate. Five harnesses that all re-find one
                # crash satisfy `target_successes=5` while carrying one piece
                # of evidence, and each one then costs a HEAD build and gets
                # counted again in the sibling total. The signature is already
                # computed, so this is a set lookup — cheap enough to be worth
                # keeping even if it turns out to reject nothing, which is what
                # happened to the Java front-end's analogous family gate
                # (deleted 2026-08-06 after 458 inert evaluations).
                #
                # Only ever fires on a signature we could actually read: an
                # unreadable one is None, never `in` the list, so it is
                # accepted. Failing closed there would let one unparseable
                # crash report stall the campaign to max_attempts.
                #
                # Second chance (2026-10-29, ARVO pilot): when the trigger gate
                # is seeded with the recorded PoC, every harness that keeps the
                # PoC's path re-finds the original crash FIRST, before any
                # exploration can show — so a signature-only gate rejected
                # every harness after the first. A harness whose crash stack
                # enters region functions no accepted harness has entered is
                # kept as coverage-distinct: on the FIXED build, where the
                # original crash is gone, it is exactly the harness that can
                # walk on into a sibling. The functions are the gate's own
                # measurement (the sanitizer's stack), not the model's claim.
                new_fns = [fn for fn in outcome.reached
                           if fn not in result.covered]
                if new_fns:
                    distinct_by = "coverage"
                    print(f"  re-finds [{outcome.signature}] but through "
                          f"{len(new_fns)} region function(s) no accepted "
                          f"harness entered: {', '.join(new_fns[:4])}"
                          + (" ..." if len(new_fns) > 4 else ""))
                else:
                    # Third chance (2026-10-30, iteration 2): the PoC seed
                    # ends every run at the known crash, so neither the
                    # crash stack nor libFuzzer's coverage dump (observed PCs
                    # are only recorded after a run that returns) can show
                    # what a harness does BEFORE the anchored call — on the
                    # dev split 7 of 15 campaigns spent 18-19 attempts being
                    # told to explore first and rejected for a crash stack
                    # that could not change. What IS observable is which
                    # project functions the harness calls: a harness that
                    # opens a route no accepted harness opens is kept as
                    # api-distinct, and it is on the FIXED build, where the
                    # known crash is gone, that the route gets walked.
                    calls = api_calls(source, self.project_api)
                    new_api = [c for c in calls if c not in result.api_used]
                    if new_api:
                        distinct_by = "api"
                        print(f"  re-finds [{outcome.signature}] but calls "
                              f"{len(new_api)} project function(s) no accepted "
                              f"harness calls: {', '.join(new_api[:6])}"
                              + (" ..." if len(new_api) > 6 else ""))
                if distinct_by == "signature":
                    print(f"  triggers, but re-finds a crash the set already "
                          f"has [{outcome.signature}] along a known path and "
                          "through project functions the set already calls; "
                          "steering off it")
                    for fn in outcome.reached:
                        if fn not in result.also_covered:
                            result.also_covered.append(fn)
                    used = result.api_used
                    repair_context = (
                        f"That harness works, but it reproduces "
                        f"`{outcome.signature}` along a path this set has "
                        "already walked, and every project function it calls "
                        "is one an accepted harness already calls"
                        + (f" ({', '.join(used[:20])}"
                           + (", ..." if len(used) > 20 else "") + ")"
                           if used else "")
                        + ", so it adds no new evidence. The fuzzer's first "
                        "input is the recorded PoC, so any harness that drives "
                        "it through the original call re-finds the original "
                        "crash before anything else; a harness is kept only if "
                        "it (a) crashes with a new signature or a crash stack "
                        "through new region functions, or (b) calls at least "
                        "one project function from the 'uncovered functions to "
                        "steer toward' list or another public entry point that "
                        "no accepted harness calls. Open a genuinely different "
                        "route: a different public entry point, mode, option "
                        "set or call sequence into the region — not a "
                        "re-ordering of the same calls. Re-output the complete "
                        "file as one code block.")
                    continue

            if outcome.triggered and self.triage is not None:
                verdict = self._triage_gate(name, source, outcome, result)
                if verdict is not None:
                    repair_context = verdict
                    continue
                if self.screen_seconds > 0:
                    verdict = self._screen(name, source, outcome, result)
                    if verdict is not None:
                        repair_context = verdict
                        continue

            if outcome.triggered:
                print(f"  ACCEPTED ({distinct_by}-distinct) — triggers on "
                      f"vulnerable build "
                      f"[{outcome.signature or outcome.crash_reason}] "
                      f"found by {outcome.found_by}")
                # Worth saying out loud when the finding is not of the class we
                # aimed at: it is still a real crash on the vulnerable build,
                # but it is not evidence about *this* bug's kind.
                if self.bug_class and outcome.found_by and \
                        outcome.found_by != self.bug_class.oracle:
                    print(f"  note: expected a {self.bug_class.oracle} "
                          f"finding for this {self.bug_class.kind} bug")
                if outcome.reached:
                    print(f"  reached: {', '.join(outcome.reached[:6])}"
                          + (" ..." if len(outcome.reached) > 6 else ""))
                result.successful.append(GenResult(
                    harness_name=name, source=source, ext=self.ext,
                    signature=outcome.signature, found_by=outcome.found_by,
                    distinct_by=distinct_by,
                    api=api_calls(source, self.project_api),
                    # The functions the crash stack proves this harness entered.
                    # Folded into the next prompt's covered list so the set
                    # spreads across the region instead of re-walking one path.
                    covered=list(outcome.reached)))
            else:
                print("  compiled but did not trigger on the vulnerable "
                      "build; re-steering")
                # Since iteration 2 a repair turn, not a fresh prompt: the
                # model should see the harness that went silent. With the PoC
                # as the first input, silence almost always means the harness
                # changed how bytes reach the API (wolfmqtt dev case 42486540:
                # 9 of 20 attempts), so that is what the turn says.
                repair_context = (
                    "That harness compiled but did not crash the vulnerable "
                    f"build within {self.verify_seconds}s, although the "
                    "fuzzer's first input was the recorded PoC that crashes "
                    "the reference harness immediately. Almost always this "
                    "means your harness no longer feeds the PoC bytes to the "
                    "API the way the reference harness does (a different "
                    "byte split, a consumed prefix, a changed option, an "
                    "early return on a check the reference harness does not "
                    "make). Keep the reference harness's byte-to-API mapping "
                    "for the PoC exactly, add your exploration around it, "
                    "and re-output the complete file as one code block.")
        return result

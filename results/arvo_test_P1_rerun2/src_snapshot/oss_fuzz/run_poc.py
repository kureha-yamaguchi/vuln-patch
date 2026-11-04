"""PoC in, N crashing harnesses out — run INSIDE an ARVO image.

    python3 -m oss_fuzz.run_poc --case-json case.json --stage vul \
        --mode poc -n 5 -m 20 --artifacts-dir /vp_out/artifacts \
        --results-json /vp_out/results.json

Stages:
  vul   (image ``n132/arvo:<id>-vul``) replay the PoC, build the root-cause
        region, run the generate → compile → trigger-gate campaign, and write
        every accepted harness under ``<artifacts>/accepted/``.
  fix   (image ``n132/arvo:<id>-fix``) rebuild each accepted harness against
        the fixed tree and fuzz it, seeded with the PoC. A crash here is a
        candidate sibling (or an incomplete fix) — the variant-analysis payoff.

Modes decide what seeds the region and what the prompt may see:
  poc        the replayed crash only (the research question's primary arm)
  poc+diff   the replayed crash plus the fix diff (``--diff-file``)
  diff       the fix diff plus the *recorded* crash stack, no replay evidence
             in the prompt (ablation: what the PoC adds over the diff)
``--region-only`` stops after the region is written (the S0 static arm): no
LLM call is made.

Everything the run is steered by, every prompt, every harness and every engine
log lands under ``--artifacts-dir`` exactly as in ``oss_fuzz.run``; the driver
(``benchmarks.arvo_variant.modal_app``) tars that directory out of the sandbox.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Dict, List, Optional

# The repo's src/ directory must be on sys.path (the driver sets PYTHONPATH).
import config  # noqa: F401  (loads .env when present)
from oss_fuzz.analysis import DiffAnalyzer
from oss_fuzz.fixfault import classify as classify_fix_fault
from oss_fuzz.artifacts import RunArtifacts
from oss_fuzz.arvo import ArvoCase, ArvoRunner, ArvoTarget, _sanitizer_name
from oss_fuzz.bugclass import classify, classify_forced
from oss_fuzz.campaign import HarnessCampaign
from oss_fuzz.crash_evidence import CrashEvidence
from oss_fuzz.ossfuzz import harness_includes, harness_source, seed_corpus_from_poc
from oss_fuzz.prompts import LibFuzzerPromptBuilder

EXIT_OK, EXIT_NO_HARNESS, EXIT_INFRA, EXIT_POC_NO_REPRO = 0, 1, 2, 5


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--case-json", required=True,
                   help="ArvoCase JSON (from arvo.db) for this image")
    p.add_argument("--stage", choices=("vul", "fix"), default="vul")
    p.add_argument("--mode", choices=("poc", "poc+diff", "diff"), default="poc")
    p.add_argument("--diff-file", default=None,
                   help="the fix diff (required for poc+diff and diff modes)")
    p.add_argument("--region-only", action="store_true",
                   help="write the root-cause region and stop (no LLM call)")
    p.add_argument("--bug-kind", choices=("auto", "crashing", "semantic"),
                   default="auto")
    p.add_argument("-n", "--target-successes", type=int, default=5)
    p.add_argument("-m", "--max-attempts", type=int, default=20)
    p.add_argument("--verify-timeout", type=int, default=120,
                   help="seconds each harness fuzzes on the vulnerable build")
    p.add_argument("--fuzz-timeout", type=int, default=300,
                   help="seconds each accepted harness fuzzes on the fixed build")
    p.add_argument("--compile-timeout", type=int, default=3600)
    p.add_argument("--harness-dir", default=None,
                   help="fix stage: directory of accepted harness sources")
    p.add_argument("--src-root", default="/src")
    p.add_argument("--out-dir", default="/out")
    p.add_argument("--poc", default="/tmp/poc")
    p.add_argument("--artifacts-dir", required=True)
    p.add_argument("--results-json", required=True)
    p.add_argument("--model", default=None)
    p.add_argument("--dry-run", action="store_true")
    return p.parse_args(argv)


def _write_json(path: str, rec: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as fh:
        json.dump(rec, fh, indent=1, default=str)


def _read(path: Optional[str]) -> str:
    if not path:
        return ""
    with open(path, errors="replace") as fh:
        return fh.read()


def _token_usage() -> Dict[str, Dict[str, int]]:
    try:
        import llm
        return llm.token_usage()
    except Exception:  # dry runs never import the SDKs
        return {}


def stage_vul(args, case: ArvoCase) -> int:
    t0 = time.time()
    label = f"arvo-{case.local_id}"
    artifacts = RunArtifacts(args.artifacts_dir, label)
    runner = ArvoRunner(case, src_root=args.src_root, out_dir=args.out_dir,
                        poc_path=args.poc, artifacts=artifacts,
                        compile_timeout=args.compile_timeout,
                        dry_run=args.dry_run)
    target = ArvoTarget.from_case(case)
    sanitizer = _sanitizer_name(case.sanitizer)
    rec: dict = {"local_id": case.local_id, "project": case.project,
                 "fuzz_target": case.fuzz_target, "stage": "vul",
                 "mode": args.mode, "region_only": args.region_only,
                 "vuln_commit": runner.checkout.commit,
                 "project_dir": runner.project_dir}
    print(f"case         : {label} {case.project}/{case.fuzz_target} "
          f"[{case.language}, {sanitizer}]")
    print(f"project dir  : {runner.project_dir} @ {runner.checkout.commit[:12]}")
    print(f"mode         : {args.mode}")

    # 1) The PoC, replayed. In 'diff' mode the replay still happens (it is the
    #    ground truth that the case is live) but the prompt sees the recorded
    #    stack, not the observed report.
    reported = CrashEvidence.from_osv(case.crash_type, case.crash_state)
    rep = runner.reproduce()
    evidence = CrashEvidence.from_run(rep.combined, poc_path=args.poc,
                                      triggered=rep.triggered,
                                      fallback=reported)
    rec["poc_reproduced"] = bool(rep.triggered)
    rec["poc_signature"] = rep.signature
    rec["poc_crash_type"] = evidence.crash_type
    print(f"poc replay   : {'CRASH ' + str(rep.signature) if rep.triggered else 'did NOT crash'}")
    if not rep.triggered and not args.dry_run:
        rec["status"] = "poc_did_not_reproduce"
        rec["seconds"] = time.time() - t0
        _write_json(args.results_json, rec)
        return EXIT_POC_NO_REPRO
    prompt_evidence = evidence if args.mode != "diff" else reported

    # 2) Bug class from what was observed (falls back to the record).
    bug_class = (classify(evidence.crash_type or case.crash_type)
                 if args.bug_kind == "auto"
                 else classify_forced(args.bug_kind, evidence.crash_type))
    rec["bug_kind"] = bug_class.kind
    rec["oracle"] = bug_class.oracle
    print(f"bug kind     : {bug_class.describe()}")

    # 3) Root-cause region. The diff is optional: with none, the crash frames
    #    alone seed the call-graph walk.
    diff_text = _read(args.diff_file) if args.mode in ("poc+diff", "diff") else ""
    if args.mode in ("poc+diff", "diff") and not diff_text:
        print("WARNING: mode needs a diff but --diff-file is empty/missing; "
              "running with the crash frames only")
    analyzer = DiffAnalyzer(language=case.language)
    seed_ev = evidence if args.mode != "diff" else reported
    t_region = time.time()
    ctx = analyzer.analyze(diff_text, runner.project_dir,
                           crash_frames=seed_ev.names,
                           crash_locations=seed_ev.locations)
    rec["region_seconds"] = time.time() - t_region
    runner.region_names = {r.name for r in ctx.reachable}
    # Every function the project defines outside its fuzz targets: what the
    # campaign's api-distinct gate resolves harness calls against. Falls back
    # to the region when the index did not build.
    index = analyzer.index_for(runner.project_dir)
    project_api = ({n.short_name for n in index.by_name.values()
                    if not n.in_harness_file} if index
                   else {r.name.split("::")[-1] for r in ctx.reachable})
    rec["project_api_size"] = len(project_api)
    rec["region_source"] = ctx.reachable_source
    rec["region_size"] = len(ctx.reachable)
    rec["region"] = [{"name": r.name, "tier": r.tier, "depth": r.depth,
                      "file": r.file, "line": r.line,
                      "entry_reachable": r.entry_reachable}
                     for r in ctx.reachable]
    rec["touched_functions"] = [f.name for f in ctx.functions]
    rec["seed_frames"] = list(seed_ev.names)
    rec["index_stats"] = ctx.index_stats
    print(f"region       : {len(ctx.reachable)} functions via "
          f"{ctx.reachable_source} in {rec['region_seconds']:.0f}s "
          f"(index: {ctx.index_stats})")

    # 4) Placement: the harness source the image's build compiles.
    ext = ".c" if case.language == "c" else ".cc"
    placement = runner.plan_harness(case.project, runner.checkout,
                                    case.fuzz_target, ext)
    if placement is None:
        rec["status"] = "infra: no harness source found under /src"
        rec["seconds"] = time.time() - t0
        _write_json(args.results_json, rec)
        print("ABORT: no file defining LLVMFuzzerTestOneInput under /src")
        return EXIT_INFRA
    rec["harness_rel_path"] = placement.rel_path
    print(f"placement    : {placement.describe()}")
    base_includes = harness_includes(args.src_root, placement.rel_path)
    base_source = harness_source(args.src_root, placement.rel_path)
    seeds = seed_corpus_from_poc(args.poc)

    artifacts.record_generation_input(
        target, ctx, sanitizer=sanitizer, bug_class=bug_class,
        vuln_commit=runner.checkout.commit, head_commit=None,
        placement=placement, reproducer=args.poc, evidence=prompt_evidence)

    if args.region_only:
        rec["status"] = "region_only"
        rec["seconds"] = time.time() - t0
        _write_json(args.results_json, rec)
        return EXIT_OK

    # 5) Campaign.
    builder = LibFuzzerPromptBuilder(language=case.language)
    harness_label = os.path.splitext(os.path.basename(placement.rel_path))[0]

    def prompt_factory(covered, signatures):
        return builder.build(
            context=ctx, covered_functions=covered,
            found_signatures=signatures, harness_name=harness_label,
            crash_type=prompt_evidence.crash_type or case.crash_type,
            crash_state=list(prompt_evidence.names),
            harness_ext=placement.ext, bug_class=bug_class,
            base_harness=placement.rel_path, base_includes=base_includes,
            base_harness_source=base_source, crash_evidence=prompt_evidence)

    if args.dry_run:
        class _Stub:
            def generate(self, messages):
                return "```cc\n" + (base_source or "") + "\n```"
        generator = _Stub()
    else:
        from llm import HarnessGenerator
        kwargs = {"temperature": 0.6, "top_p": 1.0}
        if args.model:
            kwargs["model"] = args.model
        generator = HarnessGenerator(**kwargs)
    campaign = HarnessCampaign(
        generator=generator, oss_fuzz=runner, project=case.project,
        vuln_checkout=runner.checkout, sanitizer=sanitizer, ext=placement.ext,
        placement=placement, target_successes=args.target_successes,
        max_attempts=args.max_attempts, verify_seconds=args.verify_timeout,
        bug_class=bug_class, artifacts=artifacts, seeds=seeds,
        project_api=project_api)
    t_campaign = time.time()
    result = campaign.run(prompt_factory)
    rec["campaign_seconds"] = time.time() - t_campaign
    print(f"\n== campaign: {result.achieved}/{result.target_successes} "
          f"accepted in {result.attempts} attempts ==")

    accepted_dir = os.path.join(artifacts.dir, "accepted")
    os.makedirs(accepted_dir, exist_ok=True)
    accepted: List[dict] = []
    for g in result.successful:
        path = os.path.join(accepted_dir, f"{g.harness_name}{g.ext}")
        with open(path, "w") as fh:
            fh.write(g.source)
        accepted.append({"harness": g.harness_name, "file": path,
                         "signature": g.signature, "found_by": g.found_by,
                         "distinct_by": g.distinct_by,
                         "covered": g.covered, "api": g.api})
    rec.update({
        "attempts": result.attempts,
        "accepted": accepted,
        "harnesses_accepted": result.achieved,
        "signatures": result.signatures,
        "covered_functions": result.covered,
        "infra_error": result.infra_error,
        "llm_refusals": result.llm_refusals,
        "llm_refusal_retries": result.llm_refusal_retries,
        "llm_errors": result.llm_errors,
        "token_usage": _token_usage(),
        "model": getattr(generator, "model", None),
        "seconds": time.time() - t0,
    })
    if result.infra_error and result.achieved == 0:
        rec["status"] = "infra_error"
        _write_json(args.results_json, rec)
        return EXIT_INFRA
    if result.achieved:
        rec["status"] = "ok"
    elif result.llm_refusals + result.llm_errors >= result.attempts:
        # Every attempt died in the LLM call: not a verdict on the method.
        rec["status"] = "llm_refused" if result.llm_refusals else "llm_error"
    else:
        rec["status"] = "no_harness_accepted"
    _write_json(args.results_json, rec)
    return EXIT_OK if result.achieved else EXIT_NO_HARNESS


def stage_fix(args, case: ArvoCase) -> int:
    t0 = time.time()
    label = f"arvo-{case.local_id}"
    artifacts = RunArtifacts(args.artifacts_dir, label + "-fix")
    runner = ArvoRunner(case, src_root=args.src_root, out_dir=args.out_dir,
                        poc_path=args.poc, artifacts=artifacts,
                        compile_timeout=args.compile_timeout, label="fix",
                        dry_run=args.dry_run)
    sanitizer = _sanitizer_name(case.sanitizer)
    rec: dict = {"local_id": case.local_id, "project": case.project,
                 "stage": "fix", "fix_commit": runner.checkout.commit,
                 "harnesses": []}
    # The PoC itself on the fixed build: ARVO's own check, repeated so the
    # fix image is known to be a fix for THIS input before we judge harnesses.
    rep = runner.reproduce(tag="poc_replay_fix")
    rec["poc_crashes_fix"] = bool(rep.triggered)
    rec["poc_fix_signature"] = rep.signature
    print(f"poc on fix   : {'STILL CRASHES ' + str(rep.signature) if rep.triggered else 'clean'}")

    ext = ".c" if case.language == "c" else ".cc"
    placement = runner.plan_harness(case.project, runner.checkout,
                                    case.fuzz_target, ext)
    if placement is None:
        rec["status"] = "infra: no harness source found under /src (fix)"
        _write_json(args.results_json, rec)
        return EXIT_INFRA
    seeds = seed_corpus_from_poc(args.poc)
    bug_class = classify(case.crash_type)
    hdir = args.harness_dir
    files = sorted(f for f in (os.listdir(hdir) if hdir and os.path.isdir(hdir) else [])
                   if f.endswith((".c", ".cc", ".cpp", ".cxx")))
    print(f"harnesses    : {len(files)} from {hdir}")
    for fn in files:
        name = os.path.splitext(fn)[0]
        source = _read(os.path.join(hdir, fn))
        print(f"\n-- fix run: {name} --")
        out_bin = runner.build_harness(case.project, runner.checkout, name,
                                       source, placement.ext, sanitizer,
                                       placement=placement)
        entry = {"harness": name, "built": out_bin is not None}
        if out_bin is None:
            entry["build_error"] = (runner.last_build_infra_error
                                    or runner.last_build_stderr[-800:])
            print("  did not build against the fixed tree")
            rec["harnesses"].append(entry)
            continue
        # First the PoC through the new harness (cheap, deterministic), then a
        # seeded fuzz run of --fuzz-timeout seconds.
        poc_out = runner.reproduce(placement.runtime_name(name),
                                   tag=f"fixpoc_{name}")
        entry["poc_through_harness_crashes"] = bool(poc_out.triggered)
        outcome = runner.run_fuzzer(case.project, placement.runtime_name(name),
                                    args.fuzz_timeout, sanitizer,
                                    bug_class=bug_class,
                                    log_tag=f"fix_{name}", seeds=seeds)
        entry.update({"triggered": outcome.triggered,
                      "signature": outcome.signature,
                      "found_by": outcome.found_by,
                      "needs_triage": outcome.needs_triage,
                      "artifact": outcome.artifact_path,
                      "reached": outcome.reached,
                      "timed_out": outcome.timed_out})
        # a crash on the fixed build is only a sibling candidate when it is
        # the library's crash, not the harness's or the runtime's (fixfault)
        entry["fault"] = (classify_fix_fault(outcome.signature, outcome.artifact_path,
                                             outcome.reached, source)
                          if outcome.triggered else None)
        print(("  *** CRASH ON FIXED BUILD *** " + str(outcome.signature)
               + (f"  [fault: {entry['fault']}]" if entry["fault"] else ""))
              if outcome.triggered else "  clean on the fixed build")
        rec["harnesses"].append(entry)
    rec["siblings"] = [h for h in rec["harnesses"]
                       if h.get("triggered") and not h.get("needs_triage")
                       and not h.get("fault")]
    rec["faults"] = [h for h in rec["harnesses"] if h.get("fault")]
    rec["oracle_claims"] = [h for h in rec["harnesses"]
                            if h.get("triggered") and h.get("needs_triage")]
    rec["status"] = "ok"
    rec["seconds"] = time.time() - t0
    _write_json(args.results_json, rec)
    return EXIT_OK


def main(argv=None) -> int:
    args = parse_args(argv)
    case = ArvoCase.from_json(_read(args.case_json))
    if args.stage == "vul":
        return stage_vul(args, case)
    return stage_fix(args, case)


if __name__ == "__main__":
    sys.exit(main())

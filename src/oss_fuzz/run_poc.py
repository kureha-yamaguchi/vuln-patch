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
import shutil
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
    p.add_argument("--mode", choices=("poc", "poc+diff", "diff"),
                   default=(config.GENERATION_MODE
                            if config.GENERATION_MODE in ("poc", "poc+diff", "diff")
                            else "poc"))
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
    p.add_argument("--b0-seconds", type=int, default=0,
                   help="fix stage: also fuzz the STOCK target seeded with the "
                        "PoC for this long (baseline B0); 0 = skip")
    p.add_argument("--jobs", type=int, default=1,
                   help="fix stage: concurrent fuzz runs (one core each)")
    p.add_argument("--build-label", default=None,
                   help="fix stage: P_inc | P_com (recorded, names artifacts)")
    p.add_argument("--image-id", type=int, default=None,
                   help="fix stage: ARVO id of the image this runs in (recorded)")
    p.add_argument("--export-poc", default=None,
                   help="fix stage: copy the PoC here (so a later sibling's "
                        "image can be given it)")
    p.add_argument("--src-root", default="/src")
    p.add_argument("--out-dir", default="/out")
    p.add_argument("--poc", default="/tmp/poc")
    p.add_argument("--artifacts-dir", required=True)
    p.add_argument("--results-json", required=True)
    p.add_argument("--model", default=None)
    p.add_argument("--continue-after-crash", action="store_true",
                   help="fix stage: fuzz in libFuzzer fork mode with -ignore_crashes "
                        "so a shallow unrelated crash does not end the run; every "
                        "signature-distinct crash is recorded under 'crashes'")
    p.add_argument("--root-cause-statement", action="store_true",
                   help="iteration 3: one LLM call per case writes a root-cause "
                        "statement + sibling hypotheses; harness k is assigned "
                        "hypothesis k (see prompts.root_cause_statement_messages)")
    p.add_argument("--no-crash-triage", action="store_true",
                   help="iteration 7 off: accept any crash on the vulnerable build "
                        "without classifying it (see oss_fuzz.triage)")
    p.add_argument("--screen-seconds", type=int, default=90,
                   help="iteration 7: fork-mode seconds each about-to-be-accepted "
                        "harness fuzzes on the vulnerable build so its further "
                        "crashes can be triaged; 0 = skip")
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


def _root_cause_statement(builder, generator, ctx, evidence, bug_class, artifacts,
                          max_hypotheses: int = 5):
    """Iteration 3: one model call -> structured root-cause statement.

    Failure modes (refusal, bad JSON, API error) fall back to no statement so
    the campaign still runs on the frozen prompt; the record says which."""
    from oss_fuzz.prompts import parse_root_cause_statement
    messages = builder.root_cause_statement_messages(
        ctx, evidence, bug_class, max_hypotheses=max(5, int(max_hypotheses or 5)))
    if artifacts is not None:
        artifacts.record_prompt(0, messages)
    try:
        raw = generator.generate(messages)
    except Exception as exc:  # noqa: BLE001 - never fatal
        print(f"root-cause statement call failed: {type(exc).__name__}: {exc}")
        return None
    parsed = parse_root_cause_statement(raw)
    if artifacts is not None:
        try:
            artifacts._write("prompts/root_cause_statement.txt",
                             raw + "\n\n---- parsed ----\n" + json.dumps(parsed, indent=1))
        except Exception:  # noqa: BLE001
            pass
    return parsed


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
    _ref = os.path.join(args.src_root, placement.rel_path)
    print(f"reference    : {placement.rel_path} -> "
          + (f"{len(base_source)} chars, {len(base_includes)} includes"
             if base_source else
             f"NOT READ (exists={os.path.exists(_ref)}, "
             f"isfile={os.path.isfile(_ref)}, cwd={os.getcwd()})"))
    rec["reference_harness_chars"] = len(base_source or "")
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

    root_cause = None
    if args.root_cause_statement and not args.dry_run:
        root_cause = _root_cause_statement(builder, generator, ctx,
                                           prompt_evidence, bug_class, artifacts,
                                           max_hypotheses=args.target_successes)
        rec["root_cause_statement"] = root_cause
        if root_cause:
            print(f"root cause   : {root_cause.get('root_cause', '')[:200]}")
            for i, h in enumerate(root_cause.get("sibling_hypotheses") or [], 1):
                print(f"  H{i}: {h.get('site')} — {str(h.get('why', ''))[:120]}")
        else:
            print("root cause   : statement unavailable (continuing without)")
    fresh_prompts = {"n": 0}

    def prompt_factory(covered, signatures):
        # one fresh prompt per attempt; repair turns do not come through here
        k = fresh_prompts["n"]
        fresh_prompts["n"] += 1
        return builder.build(
            context=ctx, covered_functions=covered,
            found_signatures=signatures, harness_name=harness_label,
            crash_type=prompt_evidence.crash_type or case.crash_type,
            crash_state=list(prompt_evidence.names),
            harness_ext=placement.ext, bug_class=bug_class,
            base_harness=placement.rel_path, base_includes=base_includes,
            base_harness_source=base_source, crash_evidence=prompt_evidence,
            root_cause=root_cause,
            hypothesis_index=(k if root_cause else None))
    triage = None
    if not args.no_crash_triage and not args.dry_run:
        from oss_fuzz.triage import CrashTriage, a_description as triage_a_description
        triage = CrashTriage(
            generator,
            triage_a_description(
                project=case.project, fuzz_target=case.fuzz_target,
                crash_type=prompt_evidence.crash_type or case.crash_type,
                frames=list(prompt_evidence.names),
                locations=prompt_evidence.locations,
                touched_functions=[f.name for f in ctx.functions],
                diff_text=diff_text, root_cause=root_cause,
                report_text=rep.combined if rep.triggered else ""),
            artifacts=artifacts)
        print(f"crash triage : on (gate + {args.screen_seconds}s fork-mode screen); "
              f"PoC signature {rep.signature}")
    campaign = HarnessCampaign(
        generator=generator, oss_fuzz=runner, project=case.project,
        vuln_checkout=runner.checkout, sanitizer=sanitizer, ext=placement.ext,
        placement=placement, target_successes=args.target_successes,
        max_attempts=args.max_attempts, verify_seconds=args.verify_timeout,
        bug_class=bug_class, artifacts=artifacts, seeds=seeds,
        project_api=project_api, triage=triage, poc_signature=rep.signature,
        screen_seconds=(args.screen_seconds if triage is not None else 0))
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
        "triage_rejected": result.triage_rejected,
        "screen_rejected": result.screen_rejected,
        "triage_calls": result.triage_calls,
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


def _evidence(outcome) -> dict:
    """What a crashing run says about WHERE it crashed, for attribution."""
    try:
        ev = CrashEvidence.from_run(outcome.combined, triggered=True)
        return {"crash_type": ev.crash_type, "frames": list(ev.names)[:12],
                "locations": list(ev.locations)[:12]}
    except Exception as exc:  # never let evidence parsing sink a result
        return {"crash_type": None, "frames": [], "locations": [],
                "error": f"{type(exc).__name__}: {exc}"}


def _unrunnable(outcome) -> bool:
    """The binary could not be executed at all (not a verdict on the code)."""
    return outcome.returncode == 127 or "Exec format error" in (outcome.stderr or "")


def _run_record(outcome, source: Optional[str]) -> dict:
    entry = {"triggered": outcome.triggered, "signature": outcome.signature,
             "found_by": outcome.found_by, "needs_triage": outcome.needs_triage,
             "artifact": outcome.artifact_path, "reached": outcome.reached,
             "timed_out": outcome.timed_out,
             "elapsed": round(outcome.elapsed, 1)}
    if outcome.triggered:
        entry["evidence"] = _evidence(outcome)
        # a crash on a patched build is only a library crash when it is not
        # the harness's own or the runtime's (fixfault, applied identically
        # to every arm; with no source only the fuzzer entry points count as
        # harness frames)
        entry["fault"] = classify_fix_fault(outcome.signature, outcome.artifact_path,
                                            outcome.reached, source)
    else:
        entry["fault"] = None
    return entry


def stage_fix(args, case: ArvoCase) -> int:
    """Run the accepted harness set (and the B0/B1 baselines) on a patched build.

    The image is any ``-fix`` image of the same project: A's own (P_inc) or a
    later sibling's (P_com), in which case the driver uploads A's PoC and
    passes it as ``--poc``. Everything that abstains says why; nothing is
    silently skipped.
    """
    t0 = time.time()
    label = f"arvo-{case.local_id}"
    tag = args.build_label or "fix"
    artifacts = RunArtifacts(args.artifacts_dir, f"{label}-{tag}")
    runner = ArvoRunner(case, src_root=args.src_root, out_dir=args.out_dir,
                        poc_path=args.poc, artifacts=artifacts,
                        compile_timeout=args.compile_timeout, label=tag,
                        dry_run=args.dry_run)
    sanitizer = _sanitizer_name(case.sanitizer)
    rec: dict = {"local_id": case.local_id, "project": case.project,
                 "stage": "fix", "build_label": tag, "image_id": args.image_id,
                 "fix_commit": runner.checkout.commit, "poc": args.poc,
                 "fuzz_timeout": args.fuzz_timeout, "b0_seconds": args.b0_seconds,
                 "jobs": args.jobs, "harnesses": []}
    if args.export_poc and os.path.isfile(args.poc):
        os.makedirs(os.path.dirname(os.path.abspath(args.export_poc)), exist_ok=True)
        shutil.copyfile(args.poc, args.export_poc)
        rec["poc_exported"] = args.export_poc
    rec["poc_present"] = os.path.isfile(args.poc)

    hdir = args.harness_dir
    files = sorted(f for f in (os.listdir(hdir) if hdir and os.path.isdir(hdir) else [])
                   if f.endswith((".c", ".cc", ".cpp", ".cxx")))
    print(f"harnesses    : {len(files)} from {hdir}")

    # The stock fuzz target of A in THIS image. A's own fix image always has
    # it; a later sibling's image has it only when the project still builds
    # a target of that name (~70 % of pairs share the target). When it is
    # missing, one stock compile is tried before anything abstains.
    stock = runner.binary
    rec["stock_target_present"] = os.path.isfile(stock)
    if not rec["stock_target_present"] and (args.b0_seconds or files) and not args.dry_run:
        print(f"stock target : /out/{case.fuzz_target} missing; running the stock build")
        ok, _log = runner._compile("stock_compile")
        rec["stock_compile_ok"] = ok
        rec["stock_target_present"] = os.path.isfile(stock)
    # B1: the PoC on the patched build (ARVO's own check, repeated so the
    # image is known to be a fix for THIS input before harnesses are judged).
    stock_copy = None
    if rec["stock_target_present"]:
        rep = runner.reproduce(tag=f"poc_replay_{tag}")
        if _unrunnable(rep):
            # e.g. an i386 image under gVisor: "Exec format error". Nothing in
            # this image can run, so every arm abstains (and says why).
            rec["poc_crashes_fix"] = None
            rec["abstain"] = "image_unrunnable"
            rec["abstain_detail"] = (rep.stderr or "")[-300:]
            files = []
            print(f"poc on {tag:<6}: binary cannot run here "
                  f"({(rep.stderr or '').strip()[-120:]}) -> abstain")
        else:
            rec["poc_crashes_fix"] = bool(rep.triggered)
            rec["poc_fix_signature"] = rep.signature
            if rep.triggered:
                rec["poc_fix_evidence"] = _evidence(rep)
            print(f"poc on {tag:<6}: "
                  f"{'STILL CRASHES ' + str(rep.signature) if rep.triggered else 'clean'}")
            # harness builds overwrite /out/<target>: keep the stock binary aside
            stock_copy = f"{case.fuzz_target}__stock"
            shutil.copy2(stock, os.path.join(runner.out_dir, stock_copy))
    else:
        rec["poc_crashes_fix"] = None
        rec["abstain"] = "stock_target_missing"
        print(f"poc on {tag:<6}: no /out/{case.fuzz_target} in this image (abstain)")

    ext = ".c" if case.language == "c" else ".cc"
    placement = runner.plan_harness(case.project, runner.checkout,
                                    case.fuzz_target, ext)
    if placement is None:
        rec["harness_abstain"] = "no_harness_source"
        print("harness src  : none defining LLVMFuzzerTestOneInput under /src (abstain)")
    seeds = seed_corpus_from_poc(args.poc)
    bug_class = classify(case.crash_type)

    # 1) Build every harness in turn (arvo compile is not parallel-safe) and
    #    copy each binary aside so the fuzz runs can overlap.
    built: List[tuple] = []
    for fn in files:
        name = os.path.splitext(fn)[0]
        source = _read(os.path.join(hdir, fn))
        entry = {"harness": name, "built": False}
        rec["harnesses"].append(entry)
        if placement is None:
            entry["abstain"] = "no_harness_source"
            continue
        print(f"\n-- build: {name} --")
        out_bin = runner.build_harness(case.project, runner.checkout, name,
                                       source, placement.ext, sanitizer,
                                       placement=placement)
        entry["build_seconds"] = round(runner.last_build_seconds, 1)
        if out_bin is None:
            entry["abstain"] = "build_failed"
            entry["build_error"] = (runner.last_build_infra_error
                                    or runner.last_build_stderr[-800:])
            print("  did not build against this tree (abstain)")
            continue
        copy = f"{case.fuzz_target}__{name}"
        if not args.dry_run:
            shutil.copy2(out_bin, os.path.join(runner.out_dir, copy))
        entry["built"] = True
        built.append((name, source, copy, entry))

    # 2) Fuzz: B0 (stock target, PoC-seeded) and every built harness, up to
    #    --jobs at a time, each on its own binary and corpus.
    def fuzz_harness(name, source, copy, entry):
        poc_out = runner.reproduce(copy, tag=f"fixpoc_{name}")
        entry["poc_through_harness_crashes"] = bool(poc_out.triggered)
        if poc_out.triggered:
            entry["poc_through_harness"] = {"signature": poc_out.signature,
                                            **_evidence(poc_out)}
        if getattr(args, "continue_after_crash", False):
            cont = runner.run_fuzzer_continuous(case.project, copy, args.fuzz_timeout,
                                                sanitizer, bug_class=bug_class,
                                                log_tag=f"fix_{name}", seeds=seeds)
            outcome = cont.first
            entry.update(_run_record(outcome, source))
            entry["fuzz_mode"] = cont.mode
            entry["fuzz_stats"] = cont.stats
            entry["n_artifacts"] = cont.n_artifacts
            entry["crashes"] = [_run_record(c, source) for c in cont.crashes]
            # fork mode that never covered anything: every child died before
            # the first input reached the library (wireshark val set on the
            # chain-end image: epan init aborts, 52 runs, cov 0 in 180 s).
            # That is the harness failing to start on this build, not a
            # verdict on the patch.
            if cont.mode == "fork" and cont.crashes and \
                    cont.stats.get("cov", -1) == 0 and cont.stats.get("runs", 0) < 1000:
                entry["init_fault"] = True
                print(f"  [{name}] crashes before any input reaches the library "
                      f"(fork stats {cont.stats}); not a verdict on this build")
        else:
            outcome = runner.run_fuzzer(case.project, copy, args.fuzz_timeout,
                                        sanitizer, bug_class=bug_class,
                                        log_tag=f"fix_{name}", seeds=seeds)
            entry.update(_run_record(outcome, source))
        if _unrunnable(outcome):
            entry["abstain"] = "unrunnable"
        more = (f" (+{len(entry['crashes']) - 1} more distinct)"
                if len(entry.get("crashes") or []) > 1 else "")
        print(f"  [{name}] " + (("*** CRASH ON PATCHED BUILD *** " + str(outcome.signature)
                                 + f" after {outcome.elapsed:.0f}s" + more
                                 + (f"  [fault: {entry['fault']}]" if entry["fault"] else ""))
                                if outcome.triggered else "clean"))

    def fuzz_b0():
        if getattr(args, "continue_after_crash", False):
            # Same engine as the harnesses: fork mode that ignores timeouts,
            # OOMs and crashes. A plain run ends at the first slow input
            # (wolfmqtt 42502262 dev iter8: "timeout after 25 seconds" at
            # 26 s, where the same binary found its SEGV at 4 s twice
            # before); 30-45 % of plain B0 runs ended early that way
            # (2026-11-03), which made the baseline arm a coin flip.
            cont = runner.run_fuzzer_continuous(case.project, stock_copy,
                                                args.b0_seconds, sanitizer,
                                                bug_class=bug_class,
                                                log_tag="b0_stock", seeds=seeds)
            outcome = cont.first
            rec["b0"] = {"harness": case.fuzz_target, "seconds": args.b0_seconds,
                         **_run_record(outcome, None),
                         "fuzz_mode": cont.mode, "fuzz_stats": cont.stats,
                         "n_artifacts": cont.n_artifacts,
                         "crashes": [_run_record(c, None) for c in cont.crashes]}
        else:
            outcome = runner.run_fuzzer(case.project, stock_copy, args.b0_seconds,
                                        sanitizer, bug_class=bug_class,
                                        log_tag="b0_stock", seeds=seeds)
            rec["b0"] = {"harness": case.fuzz_target, "seconds": args.b0_seconds,
                         **_run_record(outcome, None)}
        if _unrunnable(outcome):
            rec["b0"]["abstain"] = "unrunnable"
        print("  [B0 stock] " + (("*** CRASH *** " + str(outcome.signature)
                                  + f" after {outcome.elapsed:.0f}s")
                                 if outcome.triggered else "clean"))

    jobs = []
    if args.b0_seconds and stock_copy:
        jobs.append((fuzz_b0, ()))
    elif args.b0_seconds:
        rec["b0"] = {"abstain": "stock_target_missing"}
    jobs += [(fuzz_harness, b) for b in built]
    if jobs and not args.dry_run:
        import concurrent.futures as cf
        print(f"\n-- fuzzing {len(jobs)} job(s), {max(1, args.jobs)} at a time, "
              f"T={args.fuzz_timeout}s --")
        with cf.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
            futs = [ex.submit(fn, *a) for fn, a in jobs]
            for f in futs:
                f.result()

    rec["siblings"] = [h for h in rec["harnesses"]
                       if h.get("triggered") and not h.get("needs_triage")
                       and not h.get("fault")]
    rec["faults"] = [h for h in rec["harnesses"] if h.get("fault")]
    rec["oracle_claims"] = [h for h in rec["harnesses"]
                            if h.get("triggered") and h.get("needs_triage")]
    rec["n_built"] = len(built)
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

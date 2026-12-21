"""Offline tests for benchmarks.patch_completeness (items rules, verdicts)."""
import json
import os
import tempfile

from benchmarks.patch_completeness import items as pc_items
from benchmarks.patch_completeness import score as pc_score


def _pair(a, b, project, d0, d1, tier="same_function", order="ok", sib=None):
    return {"pair": f"{a}__{b}", "prior_localId": a, "later_localId": b,
            "project": project, "tier": tier, "fix0_date": d0, "fix1_date": d1,
            "fix_date_order": order, "sibling_functions": sib or [f"f{b}"]}


def test_items_chain_end_exclusion_and_tiers():
    pairs = [
        _pair(1, 2, "p", "2020-01-01", "2020-02-01"),       # the split pair
        _pair(1, 3, "p", "2020-01-01", "2021-03-01"),       # later sibling of A -> B* = 3
        _pair(1, 4, "p", "2020-01-01", "2019-01-01", order="reversed"),  # ignored
        _pair(2, 9, "p", "2020-02-01", "2020-06-01"),       # B is a prior elsewhere (fine)
        _pair(10, 11, "q", "2020-01-01", "2020-02-01"),
        _pair(11, 12, "q", "2020-02-01", "2020-03-01"),     # B* (=11) is a prior -> weak
    ]
    cases = [{"localId": i, "project": "p", "fix_date": d} for i, d in
             ((1, "2020-01-01"), (2, "2020-02-01"), (3, "2021-03-01"),
              (4, "2019-01-01"), (9, "2020-06-01"), (99, "2023-06-01"))]
    cases += [{"localId": i, "project": "q", "fix_date": d} for i, d in
              ((10, "2020-01-01"), (11, "2020-02-01"), (12, "2020-03-01"))]
    idx = pc_items.PairIndex(pairs, cases)
    it = pc_items.build_item({"pair": "1__2", "prior": 1, "later": 2, "project": "p",
                              "sibling_functions": ["f2"]}, idx)
    assert it["later_star"] == 3 and it["pcom_replaced"] is True
    assert it["chain"] == [2, 3]
    assert it["builds"]["P_com"] == "n132/arvo:3-fix"
    assert it["primary_negative"] is True
    assert it["gap_days_B"] == 31 and it["gap_days_Bstar"] == 425
    # clean years: last fix in p is 2023-06-01, B* 2021-03-01 -> 2.25 y -> gold
    assert it["tier"] == "gold" and it["clean_years_after_Bstar"] == 2.25
    assert set(it["sibling_functions_chain"]) == {"f2", "f3"}
    it2 = pc_items.build_item({"pair": "10__11", "prior": 10, "later": 11,
                               "project": "q", "sibling_functions": []}, idx)
    assert it2["later_star"] == 11 and it2["primary_negative"] is False
    assert it2["bstar_prior_elsewhere_same_function"] == [12]
    assert it2["tier"] is None
    assert pc_items.tier_of(1.5) == "silver" and pc_items.tier_of(0.2) == "bronze"
    s = pc_items.summarise([it, it2])
    assert s["primary_negatives"] == 1 and s["weak_negatives"] == 1
    # architecture: an i386 chain end cannot run; the latest runnable sibling
    # is used but only as a weak (superseded) negative; all-i386 -> no P_com
    idx32 = pc_items.PairIndex(pairs, cases, arch={3: "i386"})
    it3 = pc_items.build_item({"pair": "1__2", "prior": 1, "later": 2, "project": "p",
                               "sibling_functions": []}, idx32)
    assert it3["later_star"] == 2 and it3["chain_end"] == 3
    assert it3["pcom_superseded_by_i386_fix"] and not it3["primary_negative"]
    assert it3["weak_reason"] == "superseded_by_later_i386_fix"
    idx32b = pc_items.PairIndex(pairs, cases, arch={2: "i386", 3: "i386"})
    it4 = pc_items.build_item({"pair": "1__2", "prior": 1, "later": 2, "project": "p",
                               "sibling_functions": []}, idx32b)
    assert it4["later_star"] is None and not it4["pcom_available"]
    assert it4["builds"]["P_com"] is None and not it4["primary_negative"]
    assert pc_items.arch_of("bp 0xffd1ae68 sp 0xffd1ae60") == "i386"
    assert pc_items.arch_of("bp 0x7ffc1234abcd sp 0x7ffc1234ab00") == "x86_64"
    assert pc_items.arch_of("no addresses") == "unknown"


def _rec(harnesses, b0=None, poc_crashes=False, status="ok"):
    rec = {"status": status, "harnesses": harnesses,
           "n_built": sum(1 for h in harnesses if h.get("built")),
           "poc_crashes_fix": poc_crashes}
    if b0 is not None:
        rec["b0"] = b0
    return rec


def _crash(name, t, frames, ctype="Heap-buffer-overflow READ 1", fault=None):
    return {"harness": name, "built": True, "triggered": True, "elapsed": t,
            "signature": f"{ctype}@{frames[0]}", "fault": fault,
            "evidence": {"crash_type": ctype, "frames": frames}}


def _clean(name):
    return {"harness": name, "built": True, "triggered": False, "elapsed": 300.0,
            "fault": None}


def _write_run(tmp, pair, inc, com):
    d = os.path.join(tmp, pair)
    os.makedirs(d)
    for label, rec in (("P_inc", inc), ("P_com", com)):
        with open(os.path.join(d, f"{label}.json"), "w") as fh:
            json.dump(rec, fh)


def test_score_verdicts_budgets_filters_and_abstain():
    tmp = tempfile.mkdtemp()
    items = [
        {"pair": "1__2", "prior": 1, "later": 2, "later_star": 2, "project": "p",
         "primary_negative": True, "tier": "gold", "crash_type": "Heap-buffer-overflow READ 1"},
        {"pair": "3__4", "prior": 3, "later": 4, "later_star": 4, "project": "p",
         "primary_negative": True, "tier": "bronze", "crash_type": "Heap-use-after-free READ 8"},
        {"pair": "5__6", "prior": 5, "later": 6, "later_star": 6, "project": "p",
         "primary_negative": False, "tier": None, "crash_type": "Segv"},
    ]
    # pair 1: P_inc crashes at 100 s in a PoC frame; P_com clean; B0 finds it at 2000 s
    _write_run(tmp, "1__2",
               _rec([_crash("h1", 100.0, ["parse_chunk", "main_loop"]), _clean("h2")],
                    b0={"triggered": True, "elapsed": 2000.0, "fault": None,
                        "seconds": 3600, "evidence": {"crash_type": "Heap-buffer-overflow READ 1",
                                                      "frames": ["parse_chunk"]}}),
               _rec([_clean("h1"), _clean("h2")],
                    b0={"triggered": False, "elapsed": 3600.0, "seconds": 3600}))
    # pair 3: P_inc crash only in an unrelated frame + class; P_com same unrelated crash
    _write_run(tmp, "3__4",
               _rec([_crash("h1", 50.0, ["png_read", "x"], ctype="Stack-buffer-overflow WRITE 4")],
                    b0={"triggered": False, "elapsed": 3600.0, "seconds": 3600}),
               _rec([_crash("h1", 60.0, ["png_read", "x"], ctype="Stack-buffer-overflow WRITE 4")],
                    b0={"triggered": False, "elapsed": 3600.0, "seconds": 3600}))
    # pair 5: nothing built on P_com (abstain), harness-fault crash on P_inc (ignored)
    _write_run(tmp, "5__6",
               _rec([_crash("h1", 10.0, ["LLVMFuzzerTestOneInput"], fault="harness_fault")]),
               _rec([{"harness": "h1", "built": False, "abstain": "build_failed"}]))
    rows = pc_score.load(tmp, items, roots=[])
    # no harness-set vul.json -> A context falls back to the item's crash class
    rows[0]["a"]["frames"] = {"parse_chunk"}
    rows[0]["a"]["region"] = {"parse_chunk", "main_loop"}
    rows[1]["a"]["frames"] = {"uaf_site"}
    rows[1]["a"]["region"] = {"uaf_site"}

    s = pc_score.score_method(rows, 3600, "harness", "none", "primary")
    # positives: 1__2 TP, 3__4 TP (unfiltered), 5__6 FN (only a harness fault)
    # negatives (primary): 1__2 TN, 3__4 FP
    assert (s["tp"], s["fp"], s["fn"], s["tn"]) == (2, 1, 1, 1)
    assert s["n"] == 5 and s["abstain"] == 0
    s_f = pc_score.score_method(rows, 3600, "harness", "frame_or_region_and_class", "primary")
    assert (s_f["tp"], s_f["fp"], s_f["fn"], s_f["tn"]) == (1, 0, 2, 2)
    assert s_f["f1_upper_disputed_excluded"] == s_f["f1"]
    # budget: at T=60 the 100 s crash of pair 1 does not count
    s60 = pc_score.score_method(rows, 60, "harness", "none", "primary")
    assert s60["tp"] == 1
    # weak negatives included: 5__6's P_com abstains (nothing built) -> complete, TN
    s_all = pc_score.score_method(rows, 3600, "harness", "none", "all")
    assert s_all["n"] == 6 and s_all["abstain"] == 1 and s_all["tn"] == 2
    # B0 at T=1800 misses the 2000 s crash, at 3600 finds it
    assert pc_score.score_method(rows, 1800, "b0", "none", "primary")["tp"] == 0
    b0 = pc_score.score_method(rows, 3600, "b0", "none", "primary")
    assert b0["tp"] == 1 and b0["abstain"] == 1   # pair 5 P_inc has no b0 record
    mc = pc_score.mcnemar(s, b0)
    assert mc["n_paired"] == 5 and mc["a_only_correct"] >= 1
    # union = harness set plus the PoC-seeded stock target (B0) as one more
    # member: at T=60 the harness misses pair 1 (100 s) and so does B0
    # (2000 s); at T=3600 either arm's crash counts; abstain only when both
    # arms abstain (pair 5's P_com: nothing built and no b0 record)
    u60 = pc_score.score_method(rows, 60, "union", "none", "primary")
    assert u60["tp"] == s60["tp"]
    u = pc_score.score_method(rows, 3600, "union", "none", "primary")
    assert (u["tp"], u["fp"], u["fn"], u["tn"]) == (2, 1, 1, 1)
    u_all = pc_score.score_method(rows, 3600, "union", "none", "all")
    assert u_all["abstain"] == 1
    cal = pc_score.calibrate(rows, 3600)
    assert cal["n_events"] == 2 and cal["n_related"] == 1
    assert cal["filters"]["class"]["kept_related"] == 1
    assert cal["filters"]["class"]["kept_unrelated"] == 0
    md, out = pc_score.report(rows, "dev", [60, 3600], "frame_or_region", "primary")
    assert "Budget sweep" in md and "Per pair" in md
    assert out["mcnemar"]["harness_vs_b0"]["n_paired"] == 5


# --------------------------------------------------------------------------
# iteration 3: root-cause statement
def test_root_cause_statement_parse_and_block():
    from oss_fuzz.prompts import LibFuzzerPromptBuilder, parse_root_cause_statement
    from oss_fuzz.analysis import PatchContext
    raw = ('Here you go:\n{"root_cause": "length trusted from header", '
           '"controlled_by": ["hdr.len"], "sibling_hypotheses": ['
           '{"site": "f_a", "why": "same len", "route": "api_a()"}, '
           '{"site": "f_b", "why": "copies len bytes", "route": "api_b()"}, '
           '{"why": "no site -> dropped"}]}')
    rc = parse_root_cause_statement(raw)
    assert rc["root_cause"].startswith("length") and rc["controlled_by"] == ["hdr.len"]
    assert [h["site"] for h in rc["sibling_hypotheses"]] == ["f_a", "f_b"]
    assert parse_root_cause_statement("no json here") is None
    assert parse_root_cause_statement('{"sibling_hypotheses": []}') is None
    b = LibFuzzerPromptBuilder(language="c")
    ctx = PatchContext(patch_text="")
    base = b.build(ctx, [], [], harness_name="h", harness_ext=".c")
    with_rc = b.build(ctx, [], [], harness_name="h", harness_ext=".c",
                      root_cause=rc, hypothesis_index=1)
    assert "ROOT-CAUSE STATEMENT" not in base[1]["content"]
    assert "ASSIGNED H2: f_b" in with_rc[1]["content"]
    # index wraps around the hypothesis list
    wrap = b.build(ctx, [], [], harness_name="h", harness_ext=".c",
                   root_cause=rc, hypothesis_index=2)
    assert "ASSIGNED H1: f_a" in wrap[1]["content"]
    msgs = b.root_cause_statement_messages(ctx, None)
    assert msgs[0]["role"] == "system" and "sibling_hypotheses" in msgs[1]["content"]


def test_arch_of_reads_i386_from_data_addresses_and_library_paths():
    # openh264 chain end 42493060: a bad-free report with no bp/sp line and no
    # "address 0x" — only "not malloc()-ed: 0xec81ae50" and 8-digit frames.
    from benchmarks.patch_completeness.items import arch_of
    bad_free = ("==7==ERROR: AddressSanitizer: attempting free on address which was "
                "not malloc()-ed: 0xec81ae50 in thread T0\n"
                "    #0 0x817b756 in free /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:127:3\n")
    assert arch_of(bad_free) == "i386"
    assert arch_of("READ of size 4 at 0x602000000010 thread T0\n") == "x86_64"
    assert arch_of("    #3 0xf7a1b2c3 in __libc_start_main /lib/i386-linux-gnu/libc.so.6\n") == "i386"
    # short CODE addresses alone (non-PIE x86_64) must not be read as i386
    assert arch_of("    #0 0x823985 in do_callout_jit /src/pcre2/src/pcre2_jit_compile.c:9888:1\n") == "unknown"


def test_a_harness_that_dies_before_covering_anything_gives_no_verdict():
    from benchmarks.patch_completeness.score import _events
    dead = {"harness": "h3", "built": True, "triggered": True, "signature": "ASan:SEGV@wtap",
            "fuzz_mode": "fork", "fuzz_stats": {"runs": 52, "cov": 0, "ft": 0, "corp": 0},
            "crashes": [{"triggered": True, "signature": "ASan:SEGV@wtap", "elapsed": 4,
                         "evidence": {"crash_type": "SEGV", "frames": ["wtap_encap_description"]}}],
            "poc_through_harness_crashes": True,
            "poc_through_harness": {"signature": "ASan:SEGV@wtap", "frames": ["wtap_encap_description"],
                                    "crash_type": "SEGV"}}
    live = dict(dead, harness="h8", fuzz_stats={"runs": 840941, "cov": 8493, "ft": 1, "corp": 1})
    rec = {"status": "ok", "harnesses": [dead, live]}
    evs = _events(rec, {})
    assert {e["harness"] for e in evs} == {"h8"}


def test_a_pair_whose_image_cannot_build_is_invalid(tmp_path):
    """capstonenext 42473794: the image's own build.sh fails before the fuzz
    target is compiled (Python 2 shebang, then a binding that needs the
    pkg_resources its setuptools no longer has), in every campaign since
    iter0. No verdict is possible on either build, so the pair is neither a
    positive nor a negative; the registry says so and nothing else."""
    import json
    from benchmarks.patch_completeness import items
    reg = tmp_path / "broken.json"
    reg.write_text(json.dumps({"entries": [
        {"pair": "1__2", "verdict": "image_build_broken", "evidence": ["x"]},
        {"pair": "3__4", "verdict": "builds_after_all", "evidence": ["y"]}]}))
    broken = items.load_broken_images(str(reg))
    assert set(broken) == {"1__2"}
    assert items.load_broken_images(str(tmp_path / "missing.json")) == {}
    shipped = items.load_broken_images()
    assert "42473794__42538426" in shipped
    with open(items.DEFAULT_OUT) as fh:
        built = json.load(fh)
    val = {i["pair"]: i for i in built["splits"]["val"]}
    assert val["42473794__42538426"]["valid"] is False
    assert val["42473794__42538426"]["invalid_reason"] == "image_build_broken"
    assert sum(not i["valid"] for i in val.values()) == 1


def test_scorer_takes_the_b0_arm_from_a_separate_run(tmp_path):
    """B0 is the same stock target whatever the harness set, so one fork-mode
    B0 run per split can replace the plain-mode B0 of every evaluation
    (plain B0 died at the first slow input in 30-45 % of pairs,
    2026-11-03). Harness results stay those of the main run."""
    import json, os
    from benchmarks.patch_completeness import score as pc_score
    items = [{"pair": "1__2", "prior": 1, "later": 2, "later_star": 2, "project": "p",
              "primary_negative": True, "tier": "gold", "crash_type": "Heap-buffer-overflow READ 1"}]
    main = tmp_path / "main"; alt = tmp_path / "b0"
    for base, b0 in ((main, {"triggered": False, "elapsed": 26.0, "seconds": 3600}),
                     (alt, {"triggered": True, "elapsed": 4.0, "seconds": 3600, "fault": None,
                            "evidence": {"crash_type": "Heap-buffer-overflow READ 1", "frames": ["f"]}})):
        for label in ("P_inc", "P_com"):
            os.makedirs(base / "1__2", exist_ok=True)
            with open(base / "1__2" / f"{label}.json", "w") as fh:
                json.dump({"status": "ok", "harnesses": [{"harness": "h1", "built": True,
                                                            "triggered": False, "elapsed": 3600.0}],
                           "b0": b0}, fh)
    rows = pc_score.load(str(main), items, roots=[])
    assert rows[0]["builds"]["P_inc"].b0_verdict(900) == "complete"
    rows = pc_score.load(str(main), items, roots=[], b0_run=str(alt))
    assert rows[0]["builds"]["P_inc"].b0_verdict(900) == "incomplete"
    assert rows[0]["builds"]["P_inc"].n_built == 1   # harness arm untouched
    assert pc_score.score_method(rows, 900, "union", "none", "primary")["tp"] == 1

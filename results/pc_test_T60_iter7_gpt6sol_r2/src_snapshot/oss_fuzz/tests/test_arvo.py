"""Offline tests for the ARVO backend's pure helpers."""
import os
import tempfile

from oss_fuzz.arvo import (ArvoCase, crib_from_trace, find_harness_source,
                           project_dir)


def test_crib_from_trace_tracks_cd_and_picks_the_target_line():
    log = "\n".join([
        "+ cmake .",
        "+ make -j8",
        "+ cd build",
        "+ clang -O1 -fsanitize=fuzzer /src/p/fuzz/a.c -o /out/fuzz_a ./lib.a",
        "+ clang -O1 -fsanitize=fuzzer /src/p/fuzz/tie.c -o /out/fuzz_tie ./lib.a -lz",
        "+ clang -O1 -fsanitize=fuzzer /src/p/fuzz/tie2.c -o /out/fuzz_tie2 ./lib.a",
    ])
    cwd, cmd = crib_from_trace(log, "fuzz_tie", "/src/p")
    assert cwd == "/src/p/build"
    assert cmd.endswith("-o /out/fuzz_tie ./lib.a -lz")
    # pushd/popd restore the directory; an unrelated target yields nothing.
    log2 = "+ pushd sub\n+ clang x.c -o /out/other\n+ popd\n+ clang y.c -o /out/t\n"
    assert crib_from_trace(log2, "t", "/src/p") == ("/src/p", "clang y.c -o /out/t")
    assert crib_from_trace(log2, "missing", "/src/p") is None
    # A make-driven build leaves no traced link line -> None (full rebuild).
    assert crib_from_trace("+ make\n+ cp build/t /out/t\n", "t", "/src/p") is None


def test_find_harness_source_skips_engine_dirs_and_prefers_the_target_name():
    d = tempfile.mkdtemp()
    os.makedirs(f"{d}/libfuzzer/tests")
    os.makedirs(f"{d}/proj/fuzz")
    open(f"{d}/libfuzzer/tests/FuzzerUnittest.cpp", "w").write(
        "int LLVMFuzzerTestOneInput(const uint8_t*d,size_t s){return 0;}")
    open(f"{d}/proj/fuzz/other_fuzzer.cc", "w").write(
        "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {\n return 0;}")
    open(f"{d}/proj/fuzz/set_eval_fuzzer.cc", "w").write(
        "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) {\n return 0;}")
    assert find_harness_source(d, "set_eval_fuzzer") == "proj/fuzz/set_eval_fuzzer.cc"
    assert find_harness_source(d, "nothing_like_it") in (
        "proj/fuzz/other_fuzzer.cc", "proj/fuzz/set_eval_fuzzer.cc")
    assert project_dir(d, "proj") == f"{d}/proj"


def test_arvo_case_round_trips_and_parses_project_frames():
    c = ArvoCase(local_id=1, project="p", fuzz_target="t", crash_output=
                 "    #0 0x4 in bad_fn /src/p/a.c:10:3\n"
                 "    #1 0x5 in __asan_x /src/llvm-project/compiler-rt/x.cc:1\n"
                 "    #2 0x6 in caller(int) /src/p/b.cc:20\n")
    assert c.crash_state == ["bad_fn", "caller"]
    assert ArvoCase.from_json(c.to_json()) == c


def test_covered_functions_parses_libfuzzer_coverage_for_the_project_only():
    from oss_fuzz.arvo import covered_functions
    out = ("COVERED_FUNC: hits: 3 edges: 2/4 run_filter /src/p/lib/rar5.c:587\n"
           "COVERED_FUNC: hits: 1 edges: 1/1 mu::ParserBase::Eval(int) const /src/p/src/a.cpp:9\n"
           "COVERED_FUNC: hits: 9 edges: 9/9 fuzzer::Foo() /src/llvm-project/x.cpp:1\n"
           "COVERED_FUNC: hits: 9 edges: 9/9 other /src/other/x.c:1\n"
           "COVERED_FUNC: hits: 2 edges: 1/4 run_filter /src/p/lib/rar5.c:587\n")
    assert covered_functions(out, "/src/p") == ["run_filter", "Eval"]


def test_fixfault_classifies_fixed_build_crashes():
    from oss_fuzz.fixfault import classify, harness_functions
    src = ("static int try_roundtrip(const uint8_t *d, size_t n) {\n  assert(n);\n}\n"
           "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
           "  return try_roundtrip(data, size);\n}\n")
    assert {"try_roundtrip", "llvmfuzzertestoneinput"} <= harness_functions(src)
    empty = "/o/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709"
    assert classify("assert:/src/llvm/projects/compiler-rt/lib/asan/asan_thread.cc:203",
                    "/o/crash-1", ["GetFakeStack"]) == "runtime_fault"
    assert classify("AddressSanitizer:ABRT@raise", empty, ["log_write_dispatch"]) == "empty_input"
    assert classify("AddressSanitizer:ABRT@raise", "/o/crash-2", ["try_roundtrip"], src) == "harness_fault"
    assert classify("AddressSanitizer:global-buffer-overflow@LLVMFuzzerTestOneInput",
                    "/o/crash-3", [], src) == "harness_fault"
    # interceptor frames are skipped; the library frame below them decides
    assert classify("AddressSanitizer:stack-buffer-overflow@strchr", "/o/crash-4",
                    ["strchr", "LibRaw::parse_rollei", "LibRaw::identify"], src) is None
    assert classify("AddressSanitizer:heap-use-after-free@LookupDict2", "/o/crash-5",
                    ["LookupDict2", "LookupDictList"], src) is None


def test_arvo_runner_constructs_outside_an_image(tmp_path):
    """Regression: __init__ once read project_dir before assigning it, which
    no offline test exercised and which failed every case of a sweep."""
    from oss_fuzz.arvo import ArvoCase, ArvoRunner
    case = ArvoCase(local_id=1, project="htslib", fuzz_target="hts_open_fuzzer",
                    language="c")
    (tmp_path / "htslib").mkdir()
    r = ArvoRunner(case, src_root=str(tmp_path), out_dir=str(tmp_path),
                   dry_run=True)
    assert r.project_dir.startswith(str(tmp_path)) and r._compile_cwd == r.project_dir
    assert r.region_names == set() and r._builds_ok == 0


def test_harness_faults_are_not_tree_or_infra_problems():
    from oss_fuzz.arvo import _harness_at_fault
    from oss_fuzz.ossfuzz import _infra_error
    harness_err = "/src/wolfmqtt-fuzzers/fuzzer.cpp:239:12: error: no member named 'enable_eof'\n"
    tree_err = "+ mkdir all-fonts\nmkdir: cannot create directory 'all-fonts': File exists\n"
    link_err = ("/usr/local/lib/clang/15.0.0/lib/linux/libclang_rt.fuzzer-x86_64.a"
                "(FuzzerMain.cpp.o): in function `main':\n(.text.main+0x12): "
                "undefined reference to `LLVMFuzzerTestOneInput'\n")
    assert _harness_at_fault(harness_err, "wolfmqtt-fuzzers/fuzzer.cpp")
    assert not _harness_at_fault(harness_err, "other/dir/harness.c")
    assert not _harness_at_fault(tree_err, "wolfmqtt-fuzzers/fuzzer.cpp")
    assert _harness_at_fault(link_err, "x/fuzz.cc")
    assert _infra_error(link_err) is None


def test_crib_chains_the_harness_compile_step_before_a_link_only_line():
    """lcms-style build.sh: `clang -c harness.c` then a separate link line
    that writes /out/<target>. Relinking alone keeps the old object."""
    log = ("+ cd /src/lcms\n"
           "+ clang -O1 -fsanitize=fuzzer-no-link -c -Iinclude /src/cms_profile_fuzzer.c\n"
           "+ clang++ -O1 -fsanitize=fuzzer /src/cms_profile_fuzzer.o src/.libs/liblcms2.a -o /out/cms_profile_fuzzer\n")
    cwd, cmd = crib_from_trace(log, "cms_profile_fuzzer", "/src/lcms",
                               harness_source="cms_profile_fuzzer.c")
    assert cwd == "/src/lcms"
    assert cmd.startswith("cd /src/lcms && clang -O1") and " && cd /src/lcms && clang++ " in cmd
    assert "-c -Iinclude /src/cms_profile_fuzzer.c" in cmd and "-o /out/cms_profile_fuzzer" in cmd
    # Link-only line, no compile step anywhere: no crib at all.
    log2 = "+ clang++ a.o -o /out/t\n"
    assert crib_from_trace(log2, "t", "/src/p", harness_source="h.c") is None
    # One-line compile+link (the common OSS-Fuzz shape) is unchanged.
    log3 = "+ clang++ -fsanitize=fuzzer fuzz/h.cc lib.a -o /out/t\n"
    assert crib_from_trace(log3, "t", "/src/p", harness_source="fuzz/h.cc") == \
        ("/src/p", "clang++ -fsanitize=fuzzer fuzz/h.cc lib.a -o /out/t")
    # Without a harness source the old behaviour (last target line) holds.
    assert crib_from_trace(log2, "t", "/src/p") == ("/src/p", "clang++ a.o -o /out/t")


def test_sysctl_is_shimmed_only_when_the_kernel_key_is_missing(tmp_path, monkeypatch):
    from oss_fuzz import arvo as arvo_mod
    from oss_fuzz.arvo import ArvoCase, ArvoRunner
    case = ArvoCase(local_id=1, project="p", fuzz_target="t", language="c")
    (tmp_path / "p").mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    real = bindir / "sysctl"
    real.write_text("#!/bin/sh\necho real\n")
    monkeypatch.setenv("PATH", str(bindir))
    # key present: nothing happens
    present = tmp_path / "key"
    present.write_text("28")
    monkeypatch.setattr(arvo_mod, "_MMAP_RND_BITS_KEY", str(present))
    r = ArvoRunner(case, src_root=str(tmp_path), out_dir=str(tmp_path), dry_run=True)
    assert r._shim_sysctl() is None and real.read_text().startswith("#!/bin/sh\necho real")
    # key missing: the PATH copy is moved aside and replaced by a no-op
    monkeypatch.setattr(arvo_mod, "_MMAP_RND_BITS_KEY", str(tmp_path / "missing"))
    r = ArvoRunner(case, src_root=str(tmp_path), out_dir=str(tmp_path), dry_run=True)
    done = r._shim_sysctl()
    assert done and str(real) in done
    assert "vuln-patch: no-op" in real.read_text()
    assert (bindir / "sysctl.real").read_text().endswith("echo real\n")
    assert r._shim_sysctl() is None  # once per runner
    # a second runner finds the shim already in place and leaves it alone
    r2 = ArvoRunner(case, src_root=str(tmp_path), out_dir=str(tmp_path), dry_run=True)
    assert r2._shim_sysctl() is None


def test_tree_reset_keeps_the_untracked_harness_directory(tmp_path):
    """Regression: `git clean -xfd` removed upx's and llama.cpp's untracked
    fuzzers/ directory, and the next harness write failed with ENOENT."""
    import subprocess
    from oss_fuzz.arvo import ArvoCase, ArvoRunner
    repo = tmp_path / "p"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "lib.c").write_text("int x;\n")
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t", "PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    subprocess.run(["git", "-C", str(repo), "add", "lib.c"], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True, env=env)
    (repo / "fuzzers").mkdir()
    (repo / "fuzzers" / "h.cpp").write_text("harness\n")
    (repo / "fuzzers" / "h.dict").write_text("dict\n")
    (repo / "junk.o").write_text("obj")
    case = ArvoCase(local_id=1, project="p", fuzz_target="t", language="c")
    r = ArvoRunner(case, src_root=str(tmp_path), out_dir=str(tmp_path), dry_run=True)
    harness = str(repo / "fuzzers" / "h.cpp")
    assert r._keep_pattern(harness) == "fuzzers"
    assert r._keep_pattern(str(repo / "h.cpp")) is None
    assert r._keep_pattern(str(tmp_path / "elsewhere" / "h.cpp")) is None
    assert r._reset_tree(keep=r._keep_pattern(harness)) is True
    assert not (repo / "junk.o").exists()
    assert (repo / "fuzzers" / "h.cpp").read_text() == "harness\n"
    assert (repo / "fuzzers" / "h.dict").exists()


def test_stale_dirs_from_a_non_idempotent_build_log():
    """build.sh's `mkdir` (no -p) refusing a directory an earlier build in the
    same sandbox created: the path is reconstructed from the xtrace cwd, also
    when the step runs in a sibling checkout (imagemagick's freetype2)."""
    from oss_fuzz.arvo import _stale_dirs_from_log
    harfbuzz = ("+ mv /work/build/test/fuzzing/hb-subset-fuzzer /out/\n"
                "+ mkdir all-fonts\n"
                "mkdir: cannot create directory ‘all-fonts’: File exists\n")
    assert _stale_dirs_from_log(harfbuzz, "/src/harfbuzz") == ["/src/harfbuzz/all-fonts"]
    imagemagick = ("++ pushd /src/libjpeg-turbo\n++ popd\n"
                   "++ pushd /src/freetype2\n++ mkdir build\n"
                   "mkdir: cannot create directory 'build': File exists\n")
    assert _stale_dirs_from_log(imagemagick, "/src/imagemagick") == ["/src/freetype2/build"]
    clean = "+ mkdir -p /work/build\n[1/70] clang++ ...\n"
    assert _stale_dirs_from_log(clean, "/src/x") == []


def test_campaign_skips_the_stock_build_when_the_harness_is_at_fault():
    """A compile error inside the harness file proves the tree builds up to
    it. Re-running build.sh to check would only trip its non-idempotent
    steps (harfbuzz `mkdir all-fonts`, 2026-10-31)."""
    from oss_fuzz.campaign import HarnessCampaign

    class _Gen:
        def __init__(self):
            self.n = 0

        def generate(self, messages, **kw):
            self.n += 1
            return "```cpp\nint LLVMFuzzerTestOneInput(const unsigned char*d,size_t n){return 0;}\n```"

    class _Of:
        last_build_stderr = "x.cc:1:1: error: nope"
        last_build_infra_error = None
        last_build_harness_at_fault = True
        stock_builds = 0

        def build_harness(self, *a, **k):
            return None

        def stock_build_error(self, project, checkout, sanitizer):
            _Of.stock_builds += 1
            return "the project's own build fails"

    camp = HarnessCampaign(generator=_Gen(), oss_fuzz=_Of(), project="harfbuzz",
                           vuln_checkout=None, sanitizer="address", ext=".cc",
                           target_successes=1, max_attempts=3)
    res = camp.run(lambda covered, sigs: [{"role": "user", "content": "x"}])
    assert _Of.stock_builds == 0
    assert res.infra_error is None and res.attempts == 3


def test_a_build_that_needs_a_file_from_the_source_root_is_retried_from_there(tmp_path):
    # ndpi (val 42481886 / 42484314): build.sh runs `tar -xvzf libpcap-1.9.1.tar.gz`
    # with no cd; the tarball lives in /src, the runner's cwd was /src/ndpi.
    from oss_fuzz import arvo
    src_root = tmp_path / "src"
    proj = src_root / "ndpi"
    proj.mkdir(parents=True)
    (src_root / "libpcap-1.9.1.tar.gz").write_bytes(b"x")
    log = ("+ tar -xvzf libpcap-1.9.1.tar.gz\n"
           "tar (child): libpcap-1.9.1.tar.gz: Cannot open: No such file or directory\n"
           "tar (child): Error is not recoverable: exiting now\n")
    assert "libpcap-1.9.1.tar.gz" in arvo._relative_paths_in_build_log(log)
    r = arvo.ArvoRunner.__new__(arvo.ArvoRunner)
    r._compile_cwd, r.src_root = str(proj), str(src_root)
    assert r._missing_path_exists_in_src_root(log)
    # a path that exists nowhere is not a cwd problem
    assert not r._missing_path_exists_in_src_root(
        "+ tar -xvzf nothere.tar.gz\ntar (child): nothere.tar.gz: Cannot open: No such file or directory\n")


def test_a_sanitizer_internal_check_failure_is_not_a_finding():
    # gdal 42485959: the 2017 compiler-rt refused to start under a 1 GiB
    # stack rlimit; the campaign accepted the CHECK as a trigger and built
    # a root-cause statement and five harnesses on it.
    from oss_fuzz.ossfuzz import incidental_finding
    out = ("==12==AddressSanitizer CHECK failed: "
           "/src/llvm/projects/compiler-rt/lib/asan/asan_thread.cc:203 "
           "\"((stack_size)) <= ((0x10000000))\" (0x40000000, 0x10000000)\n"
           "    #0 0x4c1b2c in AsanCheckFailed\n")
    assert incidental_finding(out, None)
    real = ("==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
            "READ of size 1 at 0x602000000010 thread T0\n")
    assert incidental_finding(real, None) is None


def test_the_fuzz_corpus_takes_the_target_seed_corpus_from_out(tmp_path):
    import zipfile
    from oss_fuzz import arvo
    out = tmp_path / "out"; out.mkdir()
    with zipfile.ZipFile(out / "decoder_fuzzer_seed_corpus.zip", "w") as zf:
        zf.writestr("a.bin", b"AAAA"); zf.writestr("b.bin", b"BBBBBB"); zf.writestr("dir/", b"")
    (out / "decoder_fuzzer.dict").write_text('kw="x"\n')
    seeds = tmp_path / "seeds"; seeds.mkdir(); (seeds / "poc").write_bytes(b"P")
    r = arvo.ArvoRunner.__new__(arvo.ArvoRunner)
    r.out_dir = str(out)
    r.case = type("C", (), {"fuzz_target": "decoder_fuzzer"})()
    corpus = r._fresh_corpus(str(seeds))
    names = sorted(os.listdir(corpus))
    assert "poc" in names and sum(n.startswith("seed-") for n in names) == 2
    assert r.project_dict() == str(out / "decoder_fuzzer.dict")
    r.case = type("C", (), {"fuzz_target": "other"})()
    assert r.project_dict() is None


def test_stale_clone_destinations_are_removable_build_products(tmp_path):
    """rdkit's build.sh clones zlib into /src/zlib without checking; the
    first build in a sandbox works and every later one dies on the clone.
    The destination is a stale build product like a `mkdir`ed directory,
    even though it carries a .git of its own (2026-11-01)."""
    from oss_fuzz import arvo
    log = ("+ git clone --depth 1 -b master https://github.com/madler/zlib.git /src/zlib\n"
           "fatal: destination path '/src/zlib' already exists and is not an empty directory.\n")
    assert arvo._stale_dirs_from_log(log, "/src/rdkit") == []
    assert arvo._stale_dirs_from_log(log, "/src/rdkit", include_clones=True) == ["/src/zlib"]
    src = tmp_path / "src"; (src / "rdkit").mkdir(parents=True)
    (src / "zlib" / ".git").mkdir(parents=True)
    (src / "zlib" / "zlib.h").write_text("x")
    r = arvo.ArvoRunner.__new__(arvo.ArvoRunner)
    r.src_root, r.project_dir, r._compile_cwd = str(src), str(src / "rdkit"), str(src / "rdkit")
    local = log.replace("/src/zlib", str(src / "zlib"))
    assert r._remove_stale_dirs(local) == [str(src / "zlib")]
    assert not (src / "zlib").exists()
    # the project checkout itself is never removed, clone message or not
    own = local.replace(str(src / "zlib"), str(src / "rdkit"))
    assert r._remove_stale_dirs(own) == [] and (src / "rdkit").exists()


def test_stale_steps_are_retried_one_after_another(tmp_path):
    """capstone: `mkdir build`, then once that is removed `mkdir fuzz/corpus`
    (2026-11-01). Each failed rebuild names the next stale step; the retry
    keeps going while a round removes something new, and stops otherwise."""
    from oss_fuzz import arvo
    src = tmp_path / "src"; proj = src / "capstonemaster"
    (proj / "build").mkdir(parents=True); (proj / "suite" / "fuzz" / "corpus").mkdir(parents=True)
    r = arvo.ArvoRunner.__new__(arvo.ArvoRunner)
    r.src_root, r.project_dir, r._compile_cwd = str(src), str(proj), str(proj)
    logs = iter([
        (False, f"+ cd {proj}/suite\n+ mkdir fuzz/corpus\n"
                "mkdir: cannot create directory ‘fuzz/corpus’: File exists\n"),
        (True, "built\n"),
    ])
    tags = []
    def fake_compile(tag):
        tags.append(tag); return next(logs)
    r._compile = fake_compile
    first = (f"+ cd {proj}\n+ mkdir build\nmkdir: cannot create directory ‘build’: File exists\n")
    ok, log = r._retry_while_stale(False, first, "stock_build")
    assert ok and tags == ["stock_build_reset2", "stock_build_reset3"]
    assert not (proj / "build").exists() and not (proj / "suite" / "fuzz" / "corpus").exists()
    # a failure that names nothing stale is not retried
    tags.clear()
    ok, _ = r._retry_while_stale(False, "error: no such file\n", "stock_build")
    assert not ok and tags == []


def test_a_sanitizer_report_counts_even_when_the_run_then_hung(tmp_path):
    """gdal 42480771: ASan printed the heap-buffer-overflow header and
    libFuzzer's RSS thread fired in the same second; the two deadlocked and
    the run was killed at the wall timeout. 28 of 28 harnesses were read as
    'did not trigger' (2026-11-01). The report is the evidence."""
    from oss_fuzz import arvo
    r = arvo.ArvoRunner.__new__(arvo.ArvoRunner)
    r.artifacts, r.region_names, r._region_by_bare, r.project_dir = None, [], {}, str(tmp_path)
    r.out_dir = str(tmp_path)
    err = ("==14540==ERROR: AddressSanitizer: heap-buffer-overflow on address "
           "0x6100000027f4 at pc 0x000001857879 bp 0x7f6fa8b8ce00 sp 0x7f6fa8b8cdf8\n"
           "READ of size 1 at 0x6100000027f4 thread T0\n"
           "==14540== ERROR: libFuzzer: out-of-memory (used: 2646Mb; limit: 2560Mb)\n")
    artdir = tmp_path / "art"; artdir.mkdir()
    o = r._outcome(-1, "", err, True, str(artdir), "verify_x", None, 0.0)
    assert o.triggered and not o.timed_out
    assert o.signature == "AddressSanitizer:heap-buffer-overflow"
    assert o.found_by == "sanitizer"
    # a genuinely silent run that timed out is still silent
    quiet = r._outcome(-1, "", "INFO: Seed: 1\n#1000 pulse\n", True, str(artdir), "verify_y", None, 0.0)
    assert not quiet.triggered and quiet.timed_out
    # and a kill that left only libFuzzer's own OOM report is not a finding
    oom = r._outcome(-1, "", "==1== ERROR: libFuzzer: out-of-memory (used: 3000Mb; limit: 2560Mb)\n",
                     True, str(artdir), "verify_z", None, 0.0)
    assert not oom.triggered


def test_a_script_run_under_python2_is_switched_to_python3(tmp_path):
    """capstone 42473794: build.sh installs the Python binding with
    ``python setup.py install`` (python3.11 in the image) and then runs
    ``./test_corpus.py`` through its ``#!/usr/bin/python`` shebang, which is
    Python 2 there, so the import fails and the build stops before the
    fuzz target is compiled (every iteration up to 2026-11-01). The retry
    switches the shebang to python3 when the module imports there, keeps
    the switch across tree resets, and leaves a script alone when the
    module does not import under python3 either."""
    from oss_fuzz import arvo
    src = tmp_path / "src"; proj = src / "capstonemaster"
    suite = proj / "suite"; suite.mkdir(parents=True)
    script = suite / "test_corpus.py"
    script.write_text("#!/usr/bin/python\nfrom json import *\nprint(1)\n")
    log = (f"+ cd {proj}/bindings/python\n+ python setup.py install\n"
           f"+ cd {proj}/suite\n+ mkdir fuzz/corpus\n+ find MC/ -name '*.cs'\n"
           "+ ./test_corpus.py\nTraceback (most recent call last):\n"
           '  File "./test_corpus.py", line 5, in <module>\n'
           "    from json import *\nImportError: No module named json\n")
    assert arvo._py2_import_failures(log, str(proj)) == [(str(script), "json")]
    r = arvo.ArvoRunner.__new__(arvo.ArvoRunner)
    r.src_root, r.project_dir, r._compile_cwd = str(src), str(proj), str(proj)
    assert r._fix_python_shebangs(log) == [str(script)]
    # `python setup.py install` is what the trace shows, so that interpreter
    # is tried first and named in the shebang
    assert script.read_text().startswith("#!/usr/bin/env python\nfrom json")
    # a tree reset restores the file; the next build re-applies the switch
    script.write_text("#!/usr/bin/python\nfrom json import *\nprint(1)\n")
    r.dry_run = False
    r._shim_sysctl = lambda: None
    r.artifacts, r.compile_cmd, r.compile_timeout = None, "true", 10
    assert r._compile("x")[0]
    assert script.read_text().startswith("#!/usr/bin/env python\n")
    # not repeated, and not applied where python3 cannot import it either
    assert r._fix_python_shebangs(log) == []
    other = suite / "gen.py"; other.write_text("#!/usr/bin/env python2\nimport no_such_mod_xyz\n")
    log2 = (f"+ cd {proj}/suite\n+ ./gen.py\nTraceback (most recent call last):\n"
            '  File "./gen.py", line 2, in <module>\n    import no_such_mod_xyz\n'
            "ImportError: No module named no_such_mod_xyz\n")
    assert r._fix_python_shebangs(log2) == []
    assert other.read_text().startswith("#!/usr/bin/env python2")
    # a Python 3 failure is not this failure
    assert arvo._py2_import_failures(
        'File "./a.py", line 1, in <module>\nModuleNotFoundError: No module named \'x\'\n', "/s") == []

"""Unit tests for the diff -> functions and crash-output -> frames parsers."""
from db.arvo.tools import fetch as F
from db.arvo.tools.stack import crash_class, is_project_path, parse_frames, parse_stacks
from db.arvo.tools.touched import bare_name, context_function, extract_touched, unwrap_macro_name

DIFF_SIMPLE = """\
diff --git a/libr/bin/p/bin_xbe.c b/libr/bin/p/bin_xbe.c
index 1111111..2222222 100644
--- a/libr/bin/p/bin_xbe.c
+++ b/libr/bin/p/bin_xbe.c
@@ -255,7 +255,9 @@ static RList *symbols(RBinFile *bf) {
 \tif (!sym) {
 \t\treturn NULL;
 \t}
-\tfor (i = 0; i < n; i++) {
+\tif (n > MAX_SYMS) {
+\t\tn = MAX_SYMS;
+\t}
+\tfor (i = 0; i < n && sym[i]; i++) {
 \t\tadd_sym (sym[i]);
 \t}
 \treturn ret;
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1,2 +1,3 @@
 # radare2
+changed docs
 text
"""


def test_simple_hunk_uses_git_context_when_header_above_hunk():
    t = extract_touched(DIFF_SIMPLE)
    assert t.files == ["libr/bin/p/bin_xbe.c"]
    assert t.all_files == ["README.md", "libr/bin/p/bin_xbe.c"]
    assert t.functions == ["libr/bin/p/bin_xbe.c::symbols"]
    assert t.n_hunks == 2
    assert t.n_added == 5 and t.n_removed == 1


DIFF_HEADER_IN_HUNK = """\
diff --git a/src/foo.cc b/src/foo.cc
--- a/src/foo.cc
+++ b/src/foo.cc
@@ -10,12 +10,14 @@ namespace demo {
 int unchanged(int x) {
   return x;
 }

 bool Parser::Decode(const uint8_t *p, size_t n)
 {
-  if (n < 4)
+  if (n < 8)
     return false;
+  if (p == nullptr)
+    return false;
   return true;
 }
"""


def test_header_inside_hunk_wins_over_git_context():
    t = extract_touched(DIFF_HEADER_IN_HUNK)
    assert t.functions == ["src/foo.cc::Parser::Decode"]


DIFF_DELETED_FUNCTION = """\
diff --git a/lib/old.c b/lib/old.c
--- a/lib/old.c
+++ b/lib/old.c
@@ -40,9 +40,3 @@ int keep_me(void)
   return 1;
 }

-static void legacy_cleanup(struct ctx *c)
-{
-  free(c->buf);
-}
-
 int other(void)
 {
"""


def test_deleted_function_is_named_from_pre_image():
    t = extract_touched(DIFF_DELETED_FUNCTION)
    assert "lib/old.c::legacy_cleanup" in t.functions
    # the anchor of the removal falls on the first line of other() in the
    # post image; keep_me (git context) is what the post image reports.
    assert set(t.functions) <= {"lib/old.c::legacy_cleanup", "lib/old.c::keep_me",
                                "lib/old.c::other"}


DIFF_NEW_AND_REMOVED_FILES = """\
diff --git a/src/new.c b/src/new.c
new file mode 100644
--- /dev/null
+++ b/src/new.c
@@ -0,0 +1,4 @@
+int added_fn(int a)
+{
+  return a + 1;
+}
diff --git a/src/gone.cpp b/src/gone.cpp
deleted file mode 100644
--- a/src/gone.cpp
+++ /dev/null
@@ -1,3 +0,0 @@
-void gone_fn() {
-  (void)0;
-}
diff --git a/data/blob.bin b/data/blob.bin
Binary files differ
"""


def test_added_and_deleted_files():
    t = extract_touched(DIFF_NEW_AND_REMOVED_FILES)
    assert t.files == ["src/gone.cpp", "src/new.c"]
    assert t.functions == ["src/gone.cpp::gone_fn", "src/new.c::added_fn"]
    assert "data/blob.bin" in t.all_files


def test_context_function_filters_non_functions():
    assert context_function("static RList *symbols(RBinFile *bf) {") == "symbols"
    assert context_function("void Foo::bar(int x) const") == "Foo::bar"
    assert context_function("struct foo {") is None
    assert context_function("static const int table[] = {") is None
    assert context_function("if (x) {") is None
    assert context_function(None) is None


def test_unwrap_macro_name():
    assert unwrap_macro_name("static ut64 Elf_(r_bin_elf_get_baddr)(ELFOBJ *bin) {", "Elf_") == "r_bin_elf_get_baddr"
    assert unwrap_macro_name("int plain(int x) {", "plain") == "plain"
    assert unwrap_macro_name("R_API void Elf_(r_bin_elf_free)(ELFOBJ* bin) {", "Elf_") == "r_bin_elf_free"
    assert context_function("Elf_(r_bin_elf_get_baddr)(ELFOBJ *bin) {") == "r_bin_elf_get_baddr"


def test_bare_name():
    assert bare_name("foo") == "foo"
    assert bare_name("ns::Klass::method(int, char const*) const") == "method"
    assert bare_name("std::vector<std::pair<int,int>>::push_back(int)") == "push_back"
    assert bare_name("Foo::operator()(int)") == "operator()"
    assert bare_name("non-virtual thunk to Foo::bar()") == "bar"


CRASH_OUTPUT = """\
INFO: Seed: 1
Running: /tmp/poc
==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x6120 at pc 0x0b9 bp 0x7f sp 0x7f
READ of size 4 at 0x612000003618 thread T0
SCARINESS: 27 (4-byte-read-heap-use-after-free)
    #0 0xb9ae60 in symbols /src/radare2/libr/../libr/bin/p/bin_xbe.c:261:15
    #1 0xc442a0 in r_bin_object_set_items /src/radare2/libr/bin/obj.c:378:16
    #2 0x5f4c in demo::Parser::Decode(unsigned char const*, unsigned long) /src/radare2/src/p.cc:12:3
    #3 0x56ba13 in LLVMFuzzerTestOneInput /src/radare2/targets/ia_fuzz.cc:13:2
    #4 0x474ce1 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) /src/llvm-project/compiler-rt/lib/fuzzer/FuzzerLoop.cpp:556:15
    #5 0x48e572 in main /src/llvm/projects/compiler-rt/lib/fuzzer/FuzzerMain.cpp:19:10
    #6 0x7ffff6ce282f in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x2082f)
    #7 0x41f998 in _start (/out/ia_fuzz+0x41f998)

0x612000003618 is located 24 bytes inside of 280-byte region [0x612000003600,0x612000003718)
freed by thread T0 here:
    #0 0x4c1 in free /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:123
    #1 0x9a in r_buf_free /src/radare2/libr/util/buf.c:88:2 (BuildId: abc123)
    #2 0x9b in r_bin_file_free /src/radare2/libr/bin/bfile.c:300:3

previously allocated by thread T0 here:
    #0 0x4c2 in malloc /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:145
    #1 0x9c in r_buf_new /src/radare2/libr/util/buf.c:40:9

SUMMARY: AddressSanitizer: heap-use-after-free /src/radare2/libr/../libr/bin/p/bin_xbe.c:261:15 in symbols
Shadow bytes around the buggy address:
    #0 0xdead in not_a_frame /src/radare2/should_not_count.c:1:1
"""


def test_parse_frames_normalizes_path_and_bare_name():
    frames = parse_frames(CRASH_OUTPUT.splitlines()[5])
    assert frames == [{
        "frame": 0, "function": "symbols", "bare": "symbols",
        "file": "/src/radare2/libr/bin/p/bin_xbe.c", "line": 261,
    }]
    f = parse_frames("    #2 0x5f4c in demo::Parser::Decode(unsigned char const*, unsigned long) /src/x/p.cc:12:3")[0]
    assert f["bare"] == "Decode" and f["file"] == "/src/x/p.cc" and f["line"] == 12
    f = parse_frames("    #1 0x9a in r_buf_free /src/radare2/libr/util/buf.c:88:2 (BuildId: abc123)")[0]
    assert f["function"] == "r_buf_free" and f["line"] == 88


def test_parse_stacks_sections_and_project_filter():
    s = parse_stacks(CRASH_OUTPUT)
    assert [f["bare"] for f in s["crash"]] == [
        "symbols", "r_bin_object_set_items", "Decode", "LLVMFuzzerTestOneInput"]
    assert [f["bare"] for f in s["free"]] == ["r_buf_free", "r_bin_file_free"]
    assert [f["bare"] for f in s["alloc"]] == ["r_buf_new"]
    assert all(is_project_path(f["file"]) for st in s.values() for f in st)


def test_parse_stacks_without_error_banner_and_no_project_frames():
    txt = """\
    #0 0x1 in foo (/out/fuzzer+0x1)
    #1 0x2 in bar /usr/include/c++/9/bits/x.h:3:4
"""
    s = parse_stacks(txt)
    assert s == {"crash": [], "alloc": [], "free": []}


def test_project_path_filter():
    assert is_project_path("/src/gdal/gdal/frmts/x.cpp")
    assert not is_project_path("/src/llvm-project/compiler-rt/lib/asan/asan_interceptors.cpp")
    assert not is_project_path("/src/llvm/projects/compiler-rt/lib/fuzzer/FuzzerLoop.cpp")
    assert not is_project_path("/src/aflplusplus/x.c")
    assert not is_project_path("/usr/lib/x.c")


def test_crash_class():
    assert crash_class("Heap-buffer-overflow READ 4") == "Heap-buffer-overflow"
    assert crash_class("Heap-buffer-overflow READ {*}") == "Heap-buffer-overflow"
    assert crash_class("Segv on unknown address") == "Segv"
    assert crash_class("UNKNOWN READ") == "UNKNOWN"
    assert crash_class(None) == ""


def test_parse_fix_commit_forms():
    sha = "9392fc7117dd5240c76d8ab81d84b482bc968339"
    assert F.parse_fix_commit(sha) == ("single", [("commit", sha)])
    form, specs = F.parse_fix_commit(f"{sha}\n{'a' * 40}")
    assert form == "multi" and len(specs) == 2
    form, specs = F.parse_fix_commit(f"{'a' * 40}..{'b' * 40}")
    assert form == "range" and specs == [("compare", f"{'a' * 40}...{'b' * 40}")]
    assert F.parse_fix_commit("not a sha")[0] == "invalid"
    assert F.parse_fix_commit("")[0] == "invalid"


def test_github_owner_repo():
    assert F.github_owner_repo("https://github.com/OSGeo/gdal.git") == ("OSGeo", "gdal")
    assert F.github_owner_repo("https://github.com/radare/radare2") == ("radare", "radare2")
    assert F.github_owner_repo("https://gitlab.com/x/y") is None


PATCH_MAIL = """\
From 9392fc7117dd5240c76d8ab81d84b482bc968339 Mon Sep 17 00:00:00 2001
From: Dev <dev@example.org>
Date: Tue, 3 Mar 2020 10:11:12 +0100
Subject: [PATCH] Fix oob in symbols

---
 libr/bin/p/bin_xbe.c | 2 +-
 1 file changed, 1 insertion(+), 1 deletion(-)

diff --git a/libr/bin/p/bin_xbe.c b/libr/bin/p/bin_xbe.c
--- a/libr/bin/p/bin_xbe.c
+++ b/libr/bin/p/bin_xbe.c
@@ -1,3 +1,3 @@ int f(void)
 a
-b
+c
 d
--
2.25.1

From aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa Mon Sep 17 00:00:00 2001
From: Dev <dev@example.org>
Date: Wed, 4 Mar 2020 10:11:12 +0100
Subject: [PATCH] second

diff --git a/x.c b/x.c
--- a/x.c
+++ b/x.c
@@ -1 +1 @@ int g(void)
-x
+y
--
2.25.1
"""


def test_patch_to_diff_strips_mail_headers_and_signatures():
    diff, dates = F.patch_to_diff(PATCH_MAIL)
    assert dates == ["2020-03-03", "2020-03-04"]
    assert diff.startswith("diff --git a/libr/bin/p/bin_xbe.c")
    assert diff.count("diff --git ") == 2
    assert "2.25.1" not in diff and "Subject:" not in diff
    t = extract_touched(diff)
    assert t.functions == ["libr/bin/p/bin_xbe.c::f", "x.c::g"]
    assert t.n_added == 2 and t.n_removed == 2


def test_patch_to_diff_on_plain_diff():
    diff, dates = F.patch_to_diff(DIFF_SIMPLE)
    assert dates == [] and diff.startswith("diff --git a/libr/bin/p/bin_xbe.c")

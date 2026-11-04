#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Write a buffer to a path, truncating.
static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (len)
        f.write(buf, static_cast<std::streamsize>(len));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size) {
    // Same bytes->API mapping as the reference harness so the recorded PoC
    // remains a valid seed: first byte is the word length, then the word,
    // then the remainder is split into aff + dic halves.
    const char* data = reinterpret_cast<const char*>(data_in);

    if (size < 1)
        return 0;

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, static_cast<size_t>(wordlen));
    data += wordlen;
    size -= static_cast<size_t>(wordlen);

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // --- Path divergence #1 -------------------------------------------------
    // The original crash is a double-free in HashMgr::~HashMgr reached via a
    // malformed AF alias table parsed by parse_aliasf/decode_flags.  The
    // reference harness builds ONE dictionary and lets it tear down once.
    //
    // Here we build TWO independent Hunspell objects from the SAME aff/dic
    // files and run them in an interleaved construct/use/destruct order.  If
    // the alias table teardown corrupts process-global or shared state (the
    // essence of a double-free: a pointer freed once is observable again),
    // the SECOND construction or destruction reaches the same free_table /
    // free_flag / free_utf_tbl region along a DIFFERENT stack than the single
    // destructor path the earlier harnesses already covered.

    // First instance: query it fully, then let it tear down.
    int res_a = -1;
    {
        Hunspell dict_a("/tmp/test.aff", "/tmp/test.dic");
        res_a = dict_a.spell(word) ? 1 : 0;
        if (res_a == 0) {
            // Exercise suggest as well: a second consumer of the parsed
            // alias/flag tables, teardown follows after.
            dict_a.suggest(word);
        }
        // dict_a destroyed here -> HunspellImpl::~HunspellImpl ->
        // HashMgr::~HashMgr -> free_table/free_flag/free_utf_tbl.
    }

    // Second instance built from the IDENTICAL on-disk files.  A correct
    // implementation parses the same aff/dic into the same tables and must
    // agree with the first instance on spell().  Reaching here at all means
    // the first teardown did not corrupt the heap; building again re-runs the
    // alias-table parse + teardown with a fresh allocation layout, which can
    // surface the same root cause at a different free site.
    int res_b = -1;
    {
        Hunspell dict_b("/tmp/test.aff", "/tmp/test.dic");
        res_b = dict_b.spell(word) ? 1 : 0;
        if (res_b == 0)
            dict_b.suggest(word);
        // dict_b destroyed here.
    }

    // --- Oracle -------------------------------------------------------------
    // Determinism / equivalent-inputs relation: two Hunspell instances built
    // from byte-identical aff+dic files, queried with the same word, must
    // return the same spell() verdict.  No sanitizer checks this.  A
    // divergence means the parse or teardown of one instance perturbed state
    // that leaked into the other (exactly what a dangling / double-freed
    // alias pointer would do if the heap handed the memory back out).
    if (res_a != -1 && res_b != -1 && res_a != res_b) {
        fprintf(stderr,
                "[oracle:alias_nondeterministic_spell] two identical "
                "dictionaries disagree on spell(): %d vs %d\n",
                res_a, res_b);
        std::abort();
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
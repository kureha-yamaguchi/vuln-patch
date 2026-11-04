/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Write a buffer to a path.
static bool write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (!f.is_open())
        return false;
    f.write(buf, static_cast<std::streamsize>(n));
    f.close();
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    // Keep the reference harness's bytes->API mapping so the recorded PoC
    // remains a valid seed: first byte is a word length, then the word,
    // then the remainder split in half into .aff and .dic.
    const char* data = reinterpret_cast<const char*>(data_u);

    if (size < 1)
        return 0;

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, static_cast<size_t>(wordlen));
    data += wordlen;
    size -= static_cast<size_t>(wordlen);

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    if (!write_file("/tmp/test.aff", data, affsize))
        return 0;
    if (!write_file("/tmp/test.dic", data + affsize, dicsize))
        return 0;

    // --- Route 1 ---------------------------------------------------------
    // Build a first Hunspell, exercise flag-alias parsing through
    // add_dic / analyze / stem (different entry points than spell/suggest),
    // then let it be destroyed at scope exit -> HashMgr::~HashMgr path.
    // We record a deterministic fingerprint of the spell outcome so we can
    // compare it against an identical, independent construction below.
    bool spell1 = false;
    std::vector<std::string> stems1;
    std::vector<std::string> analyze1;
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Drive the same parsed flag-alias state through MULTIPLE API
        // modes, not just spell(): these each walk the flag tables that
        // decode_flags/parse_aliasf populated.
        spell1 = dict.spell(word);
        stems1 = dict.stem(word);
        analyze1 = dict.analyze(word);

        if (!spell1) {
            // suggest exercises affix expansion over the alias flag table
            std::vector<std::string> sugg = dict.suggest(word);
            // touch the results so they are not optimised away
            for (size_t i = 0; i < sugg.size(); ++i) {
                if (!sugg[i].empty() && sugg[i][0] == '\0') {
                    // never true for well-formed strings; just a use
                    std::fprintf(stderr, "%c", sugg[i][0]);
                }
            }
        }
        // dict destroyed here: HunspellImpl::~HunspellImpl ->
        //   m_HMgrs[i] -> HashMgr::~HashMgr -> free_table/free_flag.
    }

    // --- Route 2 ---------------------------------------------------------
    // Reconstruct an IDENTICAL dictionary from the same files and re-run
    // the same queries. A correct parser is a pure function of its input
    // files: two independent instances built from byte-identical aff/dic
    // MUST agree. Divergence means the first construction mutated or
    // corrupted shared/global flag-table state (the same root cause that
    // makes destruction double-free) — a fault no sanitizer reports.
    bool spell2 = false;
    std::vector<std::string> stems2;
    std::vector<std::string> analyze2;
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        spell2 = dict.spell(word);
        stems2 = dict.stem(word);
        analyze2 = dict.analyze(word);
    }

    // --- Oracle: determinism across identical independent instances ------
    if (spell1 != spell2) {
        std::fprintf(stderr,
            "[oracle:determinism-spell] identical aff/dic produced "
            "different spell() verdicts: %d vs %d\n",
            (int)spell1, (int)spell2);
        std::abort();
    }

    if (stems1.size() != stems2.size()) {
        std::fprintf(stderr,
            "[oracle:determinism-stem] identical aff/dic produced "
            "different stem() counts: %zu vs %zu\n",
            stems1.size(), stems2.size());
        std::abort();
    }
    for (size_t i = 0; i < stems1.size(); ++i) {
        if (stems1[i] != stems2[i]) {
            std::fprintf(stderr,
                "[oracle:determinism-stem] stem() result %zu differs "
                "between identical instances\n", i);
            std::abort();
        }
    }

    if (analyze1.size() != analyze2.size()) {
        std::fprintf(stderr,
            "[oracle:determinism-analyze] identical aff/dic produced "
            "different analyze() counts: %zu vs %zu\n",
            analyze1.size(), analyze2.size());
        std::abort();
    }
    for (size_t i = 0; i < analyze1.size(); ++i) {
        if (analyze1[i] != analyze2[i]) {
            std::fprintf(stderr,
                "[oracle:determinism-analyze] analyze() result %zu differs "
                "between identical instances\n", i);
            std::abort();
        }
    }

    // --- Route 3 ---------------------------------------------------------
    // Nested / overlapping lifetimes: build a second instance while the
    // first is still alive, then destroy them in a different order than
    // they were created. If flag-alias buffers are shared (aliased) across
    // instances due to the parse_aliasf/decode_flags ownership bug, the
    // second destruction will double-free along a destruction-ordering
    // that differs from the original PoC's single-instance teardown.
    {
        Hunspell* a = new Hunspell("/tmp/test.aff", "/tmp/test.dic");
        Hunspell* b = new Hunspell("/tmp/test.aff", "/tmp/test.dic");

        // touch both to force full parse/use
        (void)a->spell(word);
        (void)b->spell(word);

        // destroy in reverse-of-creation then forward — exercises
        // HashMgr::~HashMgr twice over sibling tables.
        delete a;   // teardown of first while second still alive
        delete b;   // teardown of second
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
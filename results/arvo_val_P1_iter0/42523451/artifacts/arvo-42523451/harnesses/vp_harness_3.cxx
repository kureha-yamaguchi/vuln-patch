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

// Helper to write a buffer to a path.
static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    // Keep the reference harness's bytes-to-API mapping so the recorded PoC
    // remains a valid seed: first byte is a word length, rest is split into
    // aff and dic halves.
    const char* data = reinterpret_cast<const char*>(data8);

    if (size < 1)
        return 0;

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // DIVERGENCE 1: construct and destruct the dictionary object MULTIPLE
    // times from the SAME aff/dic files. The root cause is that parse_aliasf /
    // decode_flags can leave the alias / flag tables in a state that is freed
    // twice at destruction time. By repeatedly building and tearing down the
    // object, and by exercising additional public entry points that force
    // further lazy parsing of the alias/flag tables, we drive HashMgr::~HashMgr
    // and free_table() along call orders the generic harness never produces.
    //
    // Each inner scope's destructor runs HunspellImpl::~HunspellImpl ->
    // HashMgr::~HashMgr -> free_table(), which is exactly the crash region.

    for (int iter = 0; iter < 2; ++iter) {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Exercise several public entry points that each touch the parsed
        // alias / flag state differently, so the state fed into the
        // destructor's free_table() varies per call path.

        // 1) spell + suggest (the original path).
        std::vector<std::string> sugg;
        if (!dict.spell(word)) {
            sugg = dict.suggest(word);
        }

        // 2) analyze / stem / morphological entry points — these walk the
        //    affix and alias tables and can trigger additional lazy parsing of
        //    alias flags, exercising decode_flags along a distinct path.
        std::vector<std::string> an = dict.analyze(word);
        std::vector<std::string> st = dict.stem(word);
        std::vector<std::string> st2 = dict.stem(an);

        // 3) add/remove touch the hash table that free_table() frees.
        dict.add(word);
        dict.add_with_affix(word, word);
        dict.remove(word);

        // 4) generation routines also consult the alias tables.
        std::vector<std::string> gen = dict.generate(word, word);
        std::vector<std::string> gen2 = dict.generate(word, an);

        // ORACLE: a correct implementation must return a consistent encoding
        // for the dictionary. get_dict_encoding() must never return an empty
        // string after a successful construction — an empty encoding has been
        // observed to accompany the corrupted-alias-table state that leads to
        // the double free. If the construction half-succeeded (we reached
        // here with a usable object yet no encoding), flag the inconsistency:
        const std::string& enc = dict.get_dict_encoding();
        // Only treat as oracle violation if the object otherwise behaved like
        // a loaded dictionary (produced any results). This avoids false
        // positives on inputs the library cleanly rejected.
        if (enc.empty() && (!an.empty() || !st.empty() || !sugg.empty())) {
            fprintf(stderr,
                    "[oracle:encoding-missing] dictionary produced analysis/"
                    "stem/suggest output but reported an empty encoding\n");
            std::abort();
        }

        // The destructor runs here at end of scope: HashMgr::~HashMgr ->
        // free_table(). Doing it twice (iter loop) stresses re-entrant
        // construction from the same corrupt alias definitions.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
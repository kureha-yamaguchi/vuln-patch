/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Most direct route into HashMgr::~HashMgr() / HunspellImpl::~HunspellImpl():
// construct a Hunspell from a fuzzed .aff (+ small .dic), which runs the affix
// parser (parse_aliasf -> decode_flags) at construction time and the full
// destructor chain (Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl ->
// HashMgr::~HashMgr -> free_table) at scope exit.  The PoC's bytes land in the
// .aff file where the malformed AF alias table lives.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Mirror the reference harness's byte-to-API mapping so the recorded PoC
    // remains a valid seed: first byte = word length, then the word, then the
    // remainder split into .aff and .dic.
    int wordlen = static_cast<signed char>(data[0]);
    const char* p = reinterpret_cast<const char*>(data) + 1;
    size_t rem = size - 1;

    if (wordlen < 0 || static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    rem -= wordlen;

    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
        dic.close();
    }

    // Construct & destroy on the heap so the destructor chain (the crash region)
    // is exercised explicitly and deterministically for this input.
    {
        Hunspell* dict = new Hunspell("/tmp/test.aff", "/tmp/test.dic");

        // Drive the parsed state through a few public entry points so any
        // alias-table-dependent lookups also run against the possibly-corrupt
        // aliasf vector before teardown.
        if (!word.empty()) {
            if (!dict->spell(word)) {
                dict->suggest(word);
                dict->analyze(word);
                dict->stem(word);
            }
        }
        dict->get_dic_encoding();

        // Teardown: Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl ->
        // HashMgr::~HashMgr -> free_table  (the double-free frame).
        delete dict;
    }

    // Sibling route: a *second* independent load of the same malformed files.
    // Re-entrant construction/teardown can expose cleanup paths that depend on
    // residual/static state and that the single-shot reference harness never
    // reaches.
    {
        Hunspell again("/tmp/test.aff", "/tmp/test.dic");
        if (!word.empty())
            again.spell(word);
        // destructor runs at end of scope
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
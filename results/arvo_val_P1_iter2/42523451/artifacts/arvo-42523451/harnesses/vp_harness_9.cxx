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
#include <vector>

// Keep the reference harness's bytes->files mapping so the recorded PoC
// remains a valid seed: first byte = word length, then word, then the
// remainder split into aff/dic. We then diverge by driving the parsed
// alias-flag state through public entry points the reference harness never
// touches (add_dic / stem / analyze / generate) BEFORE and around the
// destructor that reproduces the known double-free. On a fixed build the
// whole harness runs and the fuzzer explores these new routes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_u);

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    // Anchored construction: parses the aff (parse_aliasf -> decode_flags) and
    // builds the HashMgr whose destructor is the crash site.
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- NEW ROUTE 1: load a SECOND dictionary into the same object. ---
    // add_dic pushes another HashMgr into HunspellImpl::m_HMgrs, so the
    // destructor loop at hunspell.cxx:204 iterates and frees more than one
    // alias-flag table built from the same malformed aff. This multiplies the
    // double-free surface of the anchored defect along a path the reference
    // harness (single-dictionary) never takes.
    dict.add_dic("/tmp/test.dic", "/tmp/test.aff");

    // --- NEW ROUTE 2: drive the parsed alias-flag state through morphology
    // entry points not exercised by the reference harness's spell/suggest. ---
    std::vector<std::string> slst;

    // get_dic_encoding touches the hash manager's parsed encoding state.
    const char* enc = dict.get_dic_encoding();
    (void)enc;

    slst = dict.stem(word);
    slst = dict.analyze(word);
    slst = dict.generate(word, word);

    // Also re-exercise suggest to walk the (now two-dictionary) hash tables.
    std::vector<std::string> sug = dict.suggest(word);
    (void)sug;

    // Oracle: suffix_suggest / spell consistency on an empty query. A correct
    // implementation must treat spell("") deterministically; drive it to force
    // the extra HashMgr through the lookup path before teardown.
    bool s1 = dict.spell(std::string());
    bool s2 = dict.spell(std::string());
    if (s1 != s2) {
        fprintf(stderr, "[oracle:spell-determinism] spell(\"\") nondeterministic\n");
        std::abort();
    }

    // Returning here destroys `dict` -> Hunspell::~Hunspell ->
    // HunspellImpl::~HunspellImpl (now looping over MULTIPLE HashMgrs) ->
    // HashMgr::~HashMgr / free_table, the anchored crash site, reached via a
    // multi-dictionary route the accepted harnesses do not cover.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
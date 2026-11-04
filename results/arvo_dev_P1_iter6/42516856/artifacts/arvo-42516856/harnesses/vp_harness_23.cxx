/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// H6 route: drive the SAME parsed dictionary + PoC word through the
// morphological generation / analysis machinery (Hunspell::generate,
// Hunspell::add_with_affix) which reaches AffixMgr::compound_check_morph
// and the compound word-splitting indexing on a path the suggest-side
// fix does not harden. We keep the reference harness's byte->API mapping
// EXACTLY so the recorded PoC still anchors, then take the new route
// BEFORE the anchored spell/suggest so a fixed build still explores it.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

    // --- byte->API mapping identical to the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;

    std::ofstream wrd("/tmp/test.word",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    wrd.write(data, wordlen);
    wrd.close();

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::ofstream aff("/tmp/test.aff",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE (runs before the anchored call) ----
    // Drive the parsed compound settings through the morphological /
    // generation entry points. These reach compound word splitting and
    // AffixMgr::compound_check_morph, indexing the candidate word the same
    // unchecked way, but via analyze/stem/generate rather than suggest.

    // 1) stem + analyze on the PoC word -> morphological compound path
    {
        std::vector<std::string> st = dict.stem(word);
        std::vector<std::string> an = dict.analyze(word);

        // Feed each analysis result back through generation: this exercises
        // the generate() machinery (not called by any accepted harness) with
        // compound-flagged stems, driving compound_check_morph with words
        // whose length does not match what cmin/cmax expect.
        for (size_t k = 0; k < st.size() && k < 8; ++k) {
            std::vector<std::string> g1 = dict.generate(word, st[k]);
            for (size_t j = 0; j < g1.size() && j < 4; ++j) {
                // re-run analysis on generated forms (re-entrant compound path)
                dict.analyze(g1[j]);
            }
        }
    }

    // 2) generate using the raw word as its own example stem. generate()
    //    is a public entry point that no accepted harness calls; it drives
    //    the suffix/compound expansion over the fuzzer-controlled compound
    //    settings, a route the suggest-side fix never touched.
    {
        std::vector<std::string> g = dict.generate(word, word);
        for (size_t j = 0; j < g.size() && j < 4; ++j) {
            // and push generated compound forms through stem again
            dict.stem(g[j]);
        }
    }

    // 3) add_with_affix / add: mutate the live dictionary with the PoC word
    //    carrying the example word's affix flags, then re-run morphological
    //    analysis. This can create short/compound-flagged stems reached by
    //    compound_check_morph with a length the pattern/triple logic
    //    over-reads. add()/add_with_affix() are not in the covered set.
    {
        if (!word.empty()) {
            dict.add_with_affix(word, word);
            dict.add(word);
            std::vector<std::string> an2 = dict.analyze(word);
            for (size_t j = 0; j < an2.size() && j < 4; ++j)
                dict.generate(word, an2[j]);
            dict.stem(word);
            dict.remove(word);
        }
    }

    // ---- ANCHOR: reproduce the reference harness's exact tail call ----
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
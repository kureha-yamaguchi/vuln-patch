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

// H4 variant: inject REP / MAP tables (plus compounding flags) into the .aff
// so compound_check receives words whose lengths come from REP/MAP replacement
// rather than the input word, exercising twowords/replchars/mapchars paths.
// Route-in difference: drive the same parsed word through the public
// Hunspell::analyze and Hunspell::stem entry points (morphological analysis /
// stemming), which no accepted harness calls, BEFORE the anchored suggest().

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // ---- byte-to-API mapping identical to the reference harness ----
    int wordlen = data[0];       // signed char semantics, as in reference
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;
    if (wordlen < 0)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split remainder into fuzz-owned aff and dic payloads
    size_t affsize = size / 2;
    std::string fuzz_aff(data, affsize);
    size_t dicsize = size - affsize;
    std::string fuzz_dic(data + affsize, dicsize);

    // ---- build the H4 variant container: prepend REP/MAP + compound headers ----
    // We scaffold a .aff that forces the REP/MAP + compounding branches, then
    // append the raw fuzz aff bytes so the fuzzer can still mutate options freely.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "TRY esianrtolcdugmphbyfvkwzESIANRTOLCDUGMPHBYFVKWZ'.\n";
    // REP table (controls replchars -> checkword on substituted strings)
    aff += "REP 2\n";
    aff += "REP a bb\n";
    aff += "REP cc d\n";
    // MAP table (controls mapchars -> checkword on remapped strings)
    aff += "MAP 2\n";
    aff += "MAP ao\n";
    aff += "MAP eiy\n";
    // compounding so compound_check is reachable from the suggest pass
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDMIN 1\n";
    aff += "CHECKCOMPOUNDREP\n";
    aff += "CHECKCOMPOUNDTRIPLE\n";
    aff += "SIMPLIFIEDTRIPLE\n";
    // then the fuzzer-owned aff bytes (can add / override options)
    aff += fuzz_aff;

    // build a dic that carries the compound flag so first-word lookup succeeds
    std::string dic;
    dic += "4\n";
    dic += "aa/A\n";
    dic += "bb/A\n";
    dic += "cc/A\n";
    dic += "dd/A\n";
    dic += fuzz_dic;

    {
        std::ofstream afff("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), aff.size());
        afff.close();

        std::ofstream dicf("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), dic.size());
        dicf.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE: drive the word through morphological entry points first ----
    // analyze() and stem() are public entry points no accepted harness calls;
    // they reach the compound/checkword region along a different path (morph /
    // stemming) than suggest(). Run them BEFORE the anchored suggest so that on
    // a fixed build the whole new route executes.
    {
        std::vector<std::string> an = dict.analyze(word);
        for (size_t i = 0; i < an.size(); ++i)
            (void)an[i];

        std::vector<std::string> st = dict.stem(word);
        for (size_t i = 0; i < st.size(); ++i)
            (void)st[i];

        // stem over the analysis results too (secondary stemming API form)
        if (!an.empty()) {
            std::vector<std::string> st2 = dict.stem(an);
            for (size_t i = 0; i < st2.size(); ++i)
                (void)st2[i];
        }
    }

    // ---- anchored path: keep the reference bytes-to-API mapping ----
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data_, size_t size)
{
    // Keep the reference harness's byte-to-API mapping EXACTLY so the
    // recorded PoC remains a valid seed.
    const char* data = reinterpret_cast<const char*>(data_);

    if (size < 1)
        return 0;

    // use first byte as len of following word to feed into the spell checking
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::ofstream wrd("/tmp/test.word", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    wrd.write(data, wordlen);
    wrd.close();

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // take the rest and split into two, to make aff and dic
    size_t affsize = size / 2;
    std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE (H6): drive the SAME parsed dictionary and the SAME word
    // through the morphological-analysis entry points, which run the
    // compound_check_morph twin of compound_check. These reach the same
    // cmin/cmax + CHECKCOMPOUNDPATTERN + triple-letter word-indexing logic on
    // a DIFFERENT fix site than the suggestion path. Do this BEFORE the
    // anchored suggest() so that on a fixed build the whole new route runs
    // and the fuzzer explores it; on the vulnerable build either site can
    // trip first.
    {
        // analyze(): morphological analysis mode -> compound_check_morph
        std::vector<std::string> morph = dict.analyze(word);
        (void)morph;

        // stem(): stemming mode -> also exercises the morph compound path
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;

        // stem() on the analysis results feeds short/altered morph tokens back
        // in, re-entering the morph compound path with words whose length does
        // not match what cmin/cmax expect.
        if (!morph.empty()) {
            std::vector<std::string> stems2 = dict.stem(morph);
            (void)stems2;
        }

        // Metamorphic/oracle: analyze() of a word that stem() already reduced
        // must not itself produce results that contradict a non-empty stem
        // for a word the dictionary accepts. We only assert a weak,
        // always-true relation: if the word is spelled correctly, analyze()
        // and stem() must agree on "has at least one interpretation or not"
        // is NOT universally guaranteed, so we avoid asserting that.
        // (No false-positive-prone oracle here.)
    }

    // ---- ANCHOR: reference harness byte-to-API mapping, unchanged ----
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
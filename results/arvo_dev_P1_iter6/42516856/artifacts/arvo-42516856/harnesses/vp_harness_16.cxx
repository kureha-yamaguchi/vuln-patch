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

/*
 * H6: AffixMgr::compound_check_morph
 *
 * Route-in differs from every accepted harness: instead of driving the parsed
 * dictionary state into SuggestMgr::suggest -> ... -> compound_check, we drive
 * it into the MORPHOLOGICAL twin via Hunspell::analyze() and Hunspell::stem().
 *
 * analyze()/stem() reach HunspellImpl -> ... -> AffixMgr::compound_check_morph,
 * which mirrors the same cmin/cmax loop, CHECKCOMPOUNDPATTERN pattern3 indexing
 * and triple-letter word[i+1]/word[i-1] reads as compound_check, but at a
 * DIFFERENT innermost frame and through a DIFFERENT call graph. A fix placed on
 * the suggestion side does not cover it.
 *
 * Byte-to-API mapping is kept IDENTICAL to the reference harness so the recorded
 * PoC remains valid as a seed and the suggest() anchor still fires. The morph
 * calls are done FIRST (before the anchor) so the new route is real work that
 * runs on the fixed build.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // EXACT reference mapping: first byte = word length
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split remainder into aff and dic, exactly as the reference harness does
    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE (run first, before the suggest anchor) ----------------
    // analyze() and stem() drive the same parsed compound settings into the
    // morphological compound path: AffixMgr::compound_check_morph. These are
    // public entry points that reach the under-fuzzed morph twin of the
    // crashing function, through a call graph no accepted harness walks.
    {
        std::vector<std::string> morph = dict.analyze(word);
        // Feed the morph analysis results back through stem/analyze: the
        // returned morphology strings are themselves words of varying length
        // relative to COMPOUNDMIN / CHECKCOMPOUNDPATTERN, which exercises the
        // same unchecked cmin/cmax vs word.size() assumption on short/long
        // candidates inside compound_check_morph.
        for (size_t j = 0; j < morph.size(); ++j) {
            dict.stem(morph[j]);
            dict.analyze(morph[j]);
        }

        std::vector<std::string> st = dict.stem(word);
        for (size_t j = 0; j < st.size(); ++j) {
            dict.analyze(st[j]);
        }
    }

    // ---- ANCHOR (keeps the recorded PoC valid as a seed) -----------------
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
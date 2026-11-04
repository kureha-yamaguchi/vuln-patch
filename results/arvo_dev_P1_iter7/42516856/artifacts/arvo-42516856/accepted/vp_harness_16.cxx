/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

// H4 variant route: drive the same parsed .aff/.dic/word through the
// morphological public entry points (analyze / stem) which reach the
// AffixMgr compound-check region via a path (compound_check_morph and the
// same setcminmax / neighbour-index assumptions) that NO accepted harness
// in this set has walked. We keep the reference harness's exact
// byte-to-API mapping for the anchored suggest() call so the recorded PoC
// still reproduces, then explore the new routes first on the fixed build.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

    // Reference-harness mapping, but read the length byte as UNSIGNED so a
    // first byte >= 0x80 cannot become a negative (and then huge) length and
    // crash the harness itself. The PoC's first byte is 0x32 (50), which is
    // unchanged by this, so the anchored route is preserved exactly.
    size_t wordlen = static_cast<size_t>(static_cast<unsigned char>(data[0]));
    ++data;
    --size;
    if (wordlen > size)
        return 0;

    // Build the word exactly as the reference harness does.
    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split remainder into aff / dic halves, same as the reference harness.
    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }
    {
        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTES (driven BEFORE the anchored suggest) ----
    // analyze() and stem() are public entry points no accepted harness calls.
    // They dispatch into the morphological twin of the compound-check region
    // (compound_check_morph / setcminmax / neighbour indexing) with words
    // built through a different string-construction path. On the fixed build,
    // where the originally reported crash is gone, the whole harness runs and
    // the fuzzer explores these routes from here.
    {
        std::vector<std::string> morph = dict.analyze(word);
        (void)morph;
    }
    {
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;

        // stem(const vector<string>&) overload: feeds the analysis of one
        // word through the morphological path again, re-entrant use of the
        // same region with container-constructed input.
        if (!stems.empty()) {
            std::vector<std::string> stems2 = dict.stem(stems);
            (void)stems2;
        }
    }

    // ---- ANCHOR (keep the reference harness's exact behaviour) ----
    // Preserves the recorded PoC's reproduction through suggest().
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
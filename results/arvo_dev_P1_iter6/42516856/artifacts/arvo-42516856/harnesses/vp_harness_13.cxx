#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <hunspell/hunspell.hxx>

// H6: drive the SAME parsed dictionary through the morphological analysis
// path (analyze / stem) which routes into AffixMgr::compound_check_morph,
// the morphological twin of compound_check. It mirrors the same
// i / cmin / cmax loop and the CHECKCOMPOUNDPATTERN and triple-letter
// word indexing, so the same unchecked bound (index drifting past
// word.size()) is likely present at a DIFFERENT innermost frame.
//
// We keep the reference harness's byte-to-API mapping EXACTLY so the
// recorded PoC remains a valid seed: first byte = word length, word bytes,
// then the remainder split in half into .aff and .dic. We run the new
// morphological route (analyze + stem) on that word BEFORE the anchored
// spell/suggest calls, so on the fixed build the whole harness runs and
// the fuzzer can explore the morphological path from there.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // --- carve inputs exactly as the reference harness does ---
    const char *p = reinterpret_cast<const char *>(data);
    int wordlen = p[0];          // first byte as (signed) length, like the reference
    ++p;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    // split the rest into aff and dic, same as the reference harness
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
    }
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- NEW ROUTE: morphological analysis path ---
    // analyze() and stem() drive the parsed dictionary (with its trusted
    // COMPOUNDMIN / CHECKCOMPOUNDPATTERN / CHECKCOMPOUNDTRIPLE settings)
    // through HunspellImpl's morphological machinery, which reaches
    // AffixMgr::compound_check_morph. Do this REAL work first, before the
    // anchored calls, so the fuzzer explores this path on the fixed build.
    {
        std::vector<std::string> morph = dict.analyze(word);
        // feed each analysis result back through stem() to exercise the
        // morphological compound splitting a second time with varied lengths
        for (size_t i = 0; i < morph.size() && i < 8; ++i) {
            std::vector<std::string> s2 = dict.stem(morph[i]);
            (void)s2;
        }
        std::vector<std::string> stems = dict.stem(word);
        // re-feed stems through analyze to drive compound_check_morph on
        // substrings whose length no longer matches cmin/cmax expectations.
        for (size_t i = 0; i < stems.size() && i < 8; ++i) {
            std::vector<std::string> a2 = dict.analyze(stems[i]);
            (void)a2;
        }
    }

    // --- ANCHOR: preserve the reference harness's spell/suggest mapping ---
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
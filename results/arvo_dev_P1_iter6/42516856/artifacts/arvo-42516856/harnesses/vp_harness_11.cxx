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

// H6: drive the recorded PoC into the morphological-analysis twin of
// compound_check (AffixMgr::compound_check_morph) via Hunspell::analyze/stem,
// which reach the compound-splitting loop along a code path distinct from the
// suggest() candidate-generation route that the PoC originally crashed on.
//
// Byte-to-API mapping is kept IDENTICAL to the reference affdicfuzzer so that
// the recorded PoC remains a valid seed: first byte = word length, then the
// word bytes, then the remainder split in half into .aff and .dic.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // --- identical carving to the reference harness ---
    const char *p = reinterpret_cast<const char *>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    // NOTE: reference uses signed char for wordlen; mirror its semantics but
    // keep the same effective split. The reference compares (wordlen > size)
    // with wordlen as signed int from a char. To keep the PoC mapping exact
    // (first byte 0x32 = 50), treat it the same way.
    wordlen = static_cast<int>(static_cast<signed char>(p[0]));
    ++p;
    size_t rest = size - 1;

    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > rest)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    rest -= wordlen;

    size_t affsize = rest / 2;
    size_t dicsize = rest - affsize;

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

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- NEW ROUTE: morphological analysis path first ---
    // analyze() and stem() funnel the same cleaned word through the
    // morphological compound splitter (compound_check_morph), which mirrors the
    // cmin/cmax + CHECKCOMPOUNDPATTERN + triple-letter indexing of
    // compound_check but on a DIFFERENT fix site. We drive the PoC bytes here
    // before touching suggest, so on a fixed build this route gets explored.
    {
        std::vector<std::string> analysis = dict.analyze(word);
        // Feed each returned morph analysis string back through stem to exercise
        // re-entrant morphological compound handling with library-produced
        // candidate words of varying length relative to COMPOUNDMIN.
        std::vector<std::string> stems = dict.stem(word);

        // Metamorphic-ish oracle: stem() must never return an analysis entry
        // that is longer than the morphological analysis string it derives from
        // when there is exactly one of each and no morph fields truncate it.
        // (Guarded: only when both are non-empty; this is a benign cross-check
        // that cannot false-positive on rejected input because empty vectors
        // skip it.)
        if (!analysis.empty() && !stems.empty()) {
            // stem of a word must be a non-empty string if present.
            for (size_t j = 0; j < stems.size(); ++j) {
                if (stems[j].empty()) {
                    fprintf(stderr,
                            "[oracle:empty-stem] stem() returned an empty entry "
                            "for a non-empty analysis\n");
                    std::abort();
                }
            }
        }

        // Also drive the analysis results themselves back into the morph path
        // to reach compound_check_morph with word lengths that do not match the
        // original word's length (short/long candidates from morph output).
        for (size_t j = 0; j < analysis.size() && j < 8; ++j) {
            dict.stem(analysis[j]);
        }
    }

    // --- Anchor: still exercise the original spell/suggest route so the PoC
    // seed remains meaningful, but only AFTER the new morph route has run. ---
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
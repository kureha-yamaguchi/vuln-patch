/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

// Assigned sibling: H6 -- AffixMgr::compound_check_morph, reached via the
// morphological analysis path (Hunspell::analyze / Hunspell::stem).
//
// Root cause (shared with the PoC's compound_check): the split index i and the
// CHECKCOMPOUNDPATTERN / triple-letter word indexing can drift past word.size()
// because cmin/cmax and the pattern lengths come untrusted from the .aff file
// and are never re-checked against the candidate length. compound_check_morph
// mirrors that unchecked loop on a DIFFERENT fix site.
//
// We keep the reference harness's exact byte-to-API mapping so the recorded PoC
// stays a valid seed, but we drive those same bytes through analyze()/stem()
// (which route into compound_check_morph) BEFORE the suggest() anchor. On the
// fixed build (where the suggest-side crash is gone) the whole harness runs and
// the fuzzer explores the morphological route from there.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // --- reference byte-to-API mapping, preserved EXACTLY ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test_morph.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test_morph.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test_morph.aff", "/tmp/test_morph.dic");

    // --- NEW ROUTE: morphological analysis path first ---
    // analyze() and stem() feed the cleaned word into the compound morphology
    // machinery (compound_check_morph), a sibling of the PoC's compound_check
    // that makes the same i / cmin / cmax / pattern-length assumption but lives
    // at a distinct fix site. Drive the real PoC bytes through here before the
    // suggest anchor so the fixed build explores this route.
    {
        std::vector<std::string> morph = dict.analyze(word);

        // Re-feed every analysis field back through the morphological path to
        // exercise re-entrant / repeated indexing with word lengths that do not
        // match what cmin/cmax expect for the derived strings.
        for (size_t j = 0; j < morph.size() && j < 8; ++j) {
            std::vector<std::string> st2 = dict.stem(morph[j]);
            (void)st2;
        }

        std::vector<std::string> st = dict.stem(word);

        // Stem the stems too: short / altered derived words run cmax and the
        // pattern3 compare past the candidate's end along the morph route.
        for (size_t j = 0; j < st.size() && j < 8; ++j) {
            std::vector<std::string> a2 = dict.analyze(st[j]);
            (void)a2;
        }

        // analyze the stem list by vector overload as well
        if (!st.empty()) {
            std::vector<std::string> a3 = dict.analyze(st[0]);
            (void)a3;
        }
    }

    // --- original anchor: keep the PoC's own crash path reachable so the seed
    // still maps onto a real call, but it runs AFTER the new morph route above.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
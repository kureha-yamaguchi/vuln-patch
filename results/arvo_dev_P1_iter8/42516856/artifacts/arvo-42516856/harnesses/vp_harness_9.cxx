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

// H6: SuggestMgr::forgotchar
// route: Hunspell::suggest(word) -> SuggestMgr::suggest -> forgotchar ->
//        testsug -> checkword -> compound_check
//
// Anchor: preserve the reference harness's byte-to-API mapping EXACTLY so the
// recorded PoC still drives the same bytes into suggest().
//   first byte  -> wordlen
//   next bytes  -> word
//   remainder   -> split in half -> aff / dic
//
// Explore: after loading the same compound-enabled dictionary we drive the
// *same* fuzzed word through additional public entry points not exercised by
// any accepted harness (analyze / stem), and we also re-feed the word through
// suggest for a slightly-shortened variant so that forgotchar / extrachar
// generate candidates whose length pushes cmax near the buffer boundary in
// AffixMgr::compound_check. These calls enter checkword/compound_check along
// paths the swapchar-anchored PoC does not take.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // --- reference harness byte mapping (keep verbatim) ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    // Write aff/dic to temp files (same construction the reference harness uses;
    // the PoC was shaped against exactly this split).
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // ---- NEW ROUTE WORK FIRST (runs fully on the fixed build) ----
        // Drive the same fuzzed word through public entry points no accepted
        // harness calls, so the compound/affix machinery is exercised along
        // different call orders before the anchored suggest().
        {
            std::vector<std::string> an = dict.analyze(word);
            (void)an;
        }
        {
            std::vector<std::string> st = dict.stem(word);
            (void)st;
        }

        // Shorten the candidate by one char: a word one char shorter is exactly
        // the shape forgotchar/extrachar manufacture, and spell() routes it into
        // HunspellImpl::checkword -> AffixMgr::compound_check via the spell path
        // (is_sug=0), a sibling entry into the faulting helper.
        if (!word.empty()) {
            std::string shorter = word.substr(0, word.size() - 1);
            bool ok = dict.spell(shorter);
            if (!ok) {
                std::vector<std::string> s2 = dict.suggest(shorter);
                (void)s2;
            }
        }

        // Also drive a one-char-longer candidate through spell/suggest so the
        // checkcpdtable len adjustment can push the compound_check index past
        // the buffer on the forgotchar-shaped (longer) candidate path.
        {
            std::string longer = word;
            longer.push_back('a');
            bool okl = dict.spell(longer);
            if (!okl) {
                std::vector<std::string> s3 = dict.suggest(longer);
                (void)s3;
            }
        }

        // ---- ANCHOR: the reference harness's own call sequence ----
        // This is what the recorded PoC triggers; keep it so the seed still
        // reaches the region, and so forgotchar runs over the exact PoC word.
        if (!dict.spell(word)) {
            std::vector<std::string> slst = dict.suggest(word);
            (void)slst;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
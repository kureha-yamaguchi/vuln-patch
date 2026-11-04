/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the hunspell suggest / compound_check heap-buffer-overflow.
 *
 * ROOT CAUSE (from the crash report): compound_check() walks the (possibly
 * mutated) word buffer `st` using indices derived from `setcminmax()` and from
 * COMPOUND pattern replacements (checkcpdtable). Those indices are computed
 * against the original word length, but `st` can be rewritten / resized by the
 * checkcompoundpattern logic, and the UTF-8 continuation-byte skip loop plus
 * the `st[i]` reads then run past the end of the (copied) candidate string.
 * The crashing candidate reaches compound_check via the suggestion machinery
 * (swapchar -> testsug -> checkword -> compound_check), i.e. the candidate is a
 * *mutated* copy of the input word, so the dangerous index assumptions get
 * applied to a string whose contents/length the aff/dic file controls.
 *
 * SIBLINGS: any aff+dic+word triple that drives the suggestion pipeline into
 * compound_check with a candidate whose length/indexing invariants are
 * violated. We therefore keep the reference harness's exact bytes->API mapping
 * (so the recorded PoC stays a valid seed) and then EXPLORE: we exercise more
 * of the public suggest/spell surface, including re-entrant and variant calls,
 * all of which funnel through the same under-fuzzed region.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *idata, size_t isize) {
    const char *data = reinterpret_cast<const char *>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    // --- identical bytes->API carving as the reference harness ---
    // first byte = length of the word to spell/suggest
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

    // split the rest into aff + dic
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

    // Construct the dictionary from the fuzzer-controlled aff/dic pair.
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- ANCHOR: same call shape as the reference target ---
    // This is the exact path the recorded PoC drives:
    // spell() miss -> suggest() -> SuggestMgr::suggest -> swapchar -> testsug
    //   -> checkword -> AffixMgr::compound_check
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);

        // EXPLORE 1: feed each suggestion back through spell()+suggest().
        // Suggestions are themselves mutated candidate strings; re-driving them
        // exercises compound_check with a fresh family of candidate lengths and
        // (for compound / COMPOUND-pattern aff files) different index paths.
        for (size_t i = 0; i < sug.size() && i < 8; ++i) {
            const std::string &s = sug[i];
            if (!dict.spell(s))
                dict.suggest(s);
        }
    } else {
        // EXPLORE 2: even if the original word spelled OK, still push it through
        // suggest(): the pipeline runs regardless and reaches compound_check via
        // the compound-suggestion cycle (cpdsuggest==1).
        dict.suggest(word);
    }

    // EXPLORE 3: sibling public entry points over the same parsed state.
    // These exercise alternate capitalisation / abbreviation routes inside
    // suggest_internal (INITCAP / HUHCAP / abbv '.' handling), each of which
    // re-enters SuggestMgr::suggest and therefore compound_check with a
    // differently-shaped candidate string.
    if (!word.empty()) {
        // uppercase variant drives the ALLCAP/INITCAP capture paths
        std::string upper = word;
        for (char &c : upper)
            c = (char)toupper((unsigned char)c);
        if (upper != word) {
            if (!dict.spell(upper))
                dict.suggest(upper);
        }

        // dotted / abbreviation variant exercises the abbv handling in
        // suggest_internal that appends a '.' candidate.
        std::string dotted = word;
        dotted.push_back('.');
        if (!dict.spell(dotted))
            dict.suggest(dotted);

        // analyze/stem touch the affix machinery (prefix/suffix/compound
        // lookups) that compound_check relies on, with the same word.
        dict.analyze(word);
        dict.stem(word);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
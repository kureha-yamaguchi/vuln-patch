/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/*
 * Root-cause probe for the heap-buffer-overflow in
 * AffixMgr::compound_check reached from the suggest() path
 * (SuggestMgr::suggest -> swapchar -> testsug -> checkword ->
 *  AffixMgr::compound_check).
 *
 * The crash is a READ-of-size-1 into the candidate std::string that
 * compound_check indexes with an 'i' derived from setcminmax/cmax and
 * UTF-8 skipping that can run past word.size() for pathological
 * aff/dic configurations and candidate words. The suggest machinery
 * mutates the input word (swapping / inserting / deleting chars) and
 * feeds each candidate into compound_check without re-validating the
 * byte bounds against the mutated length.
 *
 * To open a direct route into that region we must:
 *   - build a Hunspell dictionary from fuzzer-controlled aff/dic,
 *   - feed a fuzzer-controlled word to spell()/suggest() so that
 *     cpdsuggest==1 (compound suggestion) path fires compound_check.
 *
 * We keep the reference harness's byte->API mapping for the anchor
 * (first byte = word length, then word, then aff/dic split) so the
 * recorded PoC remains a valid seed, and then diverge by driving the
 * same parsed dictionary state through additional suggest entry points
 * and variant words to explore sibling bugs around the same root cause.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char *cdata = reinterpret_cast<const char *>(data);

    // first byte = length of the word, exactly as the reference harness
    int wordlen = cdata[0];
    ++cdata;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(cdata, wordlen);
    cdata += wordlen;
    size -= wordlen;

    // split remainder into aff and dic
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(cdata, affsize);
        aff.close();
    }
    {
        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(cdata + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ANCHOR: exactly the reference behaviour that found the bug.
    if (!dict.spell(word)) {
        dict.suggest(word);
    }

    // EXPLORE: drive the same parsed dictionary through additional
    // suggest entry points and word variants, all of which funnel into
    // SuggestMgr::suggest -> ... -> AffixMgr::compound_check along the
    // same cpdsuggest path but with different candidate strings/lengths.

    // 1) Always exercise suggest() directly (not gated on spell()),
    //    so compound suggestion runs even for "known" words.
    dict.suggest(word);

    // 2) Trailing dot: triggers the abbreviation/HUHCAP branches in
    //    suggest_internal that re-enter suggest with a different length.
    {
        std::string w2 = word;
        w2.push_back('.');
        dict.suggest(w2);
    }

    // 3) A word that is the original doubled: longer compound candidate
    //    that stresses the cmax/UTF-8 skip arithmetic in compound_check.
    if (!word.empty()) {
        std::string w3 = word + word;
        dict.suggest(w3);
    }

    // 4) Prepend high bytes to push the UTF-8 continuation-byte skip
    //    loop in compound_check, a prime candidate for over-read.
    {
        std::string w4;
        w4.push_back('\x80');
        w4.push_back('\xbf');
        w4 += word;
        dict.suggest(w4);
    }

    // 5) stem()/analyze() reach checkword/affix machinery through other
    //    routes over the same dictionary state.
    dict.analyze(word);
    dict.stem(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
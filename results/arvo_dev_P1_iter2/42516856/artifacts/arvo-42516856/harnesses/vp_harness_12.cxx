/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>

// Open a NEW ROUTE into the region: instead of reaching compound_check via the
// generic suggest() path the reference harness takes, drive the SAME PoC bytes
// through HunspellImpl::suggest_internal's capitalization-dependent branches by
// calling suggest() on case-variant forms of the word, and also exercise the
// FORCEUCASE / checkword route via spell_with_root/add_with_affix combinations.
//
// The key difference from accepted harnesses: before the anchored suggest()
// call we exercise generate() with a second word argument and the two-arg
// suggest-via-stem path, forcing additional entry points (generate(result,
// word, example-vector)) that drive different internal state (morphological /
// FORCEUCASE / capitalization branches feeding checkword -> compound_check).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *idata, size_t isize)
{
    const char* data = reinterpret_cast<const char*>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    // --- keep the reference harness's byte-to-API mapping EXACTLY ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- EXPLORE: new routes into the region before the anchored suggest() ---
    // These drive the same word (and case variants) through additional public
    // entry points that feed the suggestmgr/affixmgr region differently.

    // 1) case-variant words: upper and lower, to hit INITCAP/ALLCAP/HUHCAP
    //    branches in suggest_internal that reach checkword/compound_check along
    //    a different captype path than the plain lowercase PoC word.
    {
        std::string up = word;
        for (size_t i = 0; i < up.size(); ++i)
            if (up[i] >= 'a' && up[i] <= 'z') up[i] = (char)(up[i] - 'a' + 'A');
        if (up != word && !dict.spell(up))
            dict.suggest(up);
    }
    {
        std::string lo = word;
        for (size_t i = 0; i < lo.size(); ++i)
            if (lo[i] >= 'A' && lo[i] <= 'Z') lo[i] = (char)(lo[i] - 'A' + 'a');
        if (lo != word && !dict.spell(lo))
            dict.suggest(lo);
    }
    {
        // Mixed/huh-cap variant: capitalize first letter only.
        std::string ic = word;
        if (!ic.empty() && ic[0] >= 'a' && ic[0] <= 'z')
            ic[0] = (char)(ic[0] - 'a' + 'A');
        if (ic != word && !dict.spell(ic))
            dict.suggest(ic);
    }

    // 2) generate(result, word, example) -- a public entry point no accepted
    //    harness calls, driving morphological generation over the dictionary
    //    built from the PoC bytes.  This reaches different affixmgr paths.
    {
        std::vector<std::string> gen;
        dict.generate(gen, word, word);
    }

    // 3) stem(result, word) -- vector overload (uncovered route into affixmgr).
    {
        std::vector<std::string> st;
        dict.stem(st, word);
    }

    // 4) analyze(word) -- morphological analysis entry point.
    {
        std::vector<std::string> an = dict.analyze(word);
        (void)an;
    }

    // 5) suffix_suggest(result, word) -- suffix-based suggestion route.
    {
        std::vector<std::string> sf;
        dict.suffix_suggest(sf, word);
    }

    // --- ANCHOR: reproduce the original PoC route last so that on the fixed
    //     build everything above runs first. ---
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
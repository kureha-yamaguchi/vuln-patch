/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data_, size_t size)
{
    const char* data = reinterpret_cast<const char*>(data_);

    if (size < 1)
        return 0;

    // Keep the reference harness's bytes-to-API mapping so the recorded PoC
    // stays a valid seed: first byte = word length, then word, then aff/dic.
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
    std::ofstream aff("/tmp/test.aff",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE INTO THE REGION ----
    //
    // The accepted set drives the input through Hunspell::suggest directly.
    // Here we open different public entry points that route into
    // HunspellImpl::checkword (the "route-in" function that itself calls
    // AffixMgr::compound_check) and into the FORCEUCASE / abbreviation
    // checkword branch of suggest_internal that the plain-suggest PoC path
    // does not exercise.

    // 1) spell_with_root: distinct public entry point. This goes through
    //    HunspellImpl::spell -> checkword -> (with compound dictionaries)
    //    compound_check along a path plain suggest() does not take first.
    {
        std::string root;
        dict.spell(word, NULL, &root);
    }

    // 2) Run the word through input conversion first, then feed the converted
    //    form into the suggestion machinery. This can change captype/abbv and
    //    reach the FORCEUCASE checkword() branch and the abbreviation
    //    ("word.") re-suggest branch inside suggest_internal.
    {
        std::string converted;
        if (dict.input_conv(word, converted) && !converted.empty()) {
            if (!dict.spell(converted))
                dict.suggest(converted);
        }
    }

    // 3) Dot-suffixed word to force the abbreviation path (abbv != 0) in
    //    suggest_internal, which issues an extra pSMgr->suggest on "<word>."
    //    -> swapchar/testsug/checkword/compound_check with a different
    //    candidate length than the primary PoC route.
    {
        std::string dotted = word;
        dotted.push_back('.');
        if (!dict.spell(dotted))
            dict.suggest(dotted);
    }

    // 4) Finally the anchored route, so the recorded PoC still reproduces and
    //    the harness remains seed-compatible. On a fixed build this runs after
    //    all the new routes above have been explored.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
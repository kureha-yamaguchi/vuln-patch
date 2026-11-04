/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *rawdata, size_t size)
{
    // Keep the reference harness's byte-to-API mapping EXACTLY so the
    // recorded PoC remains a valid seed and still drives the same word.
    const char* data = reinterpret_cast<const char*>(rawdata);

    if (size < 1)
        return 0;

    // use first byte as len of following word to feed into the spell checking
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // take the rest and split into two, to make aff and dic
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // -----------------------------------------------------------------
    // NEW ROUTE 1: drive the SAME word bytes through the spell() overload
    // that returns info + root out-parameters. This public entry point
    // path is distinct from the generic bool spell(word) used by the
    // reference harness; it steers through HunspellImpl::checkword ->
    // AffixMgr::compound_check with the info flags populated, exercising
    // the compound machinery along a different argument configuration
    // than the plain suggest() route, before we reach the anchored call.
    // -----------------------------------------------------------------
    int info = 0;
    std::string root;
    bool ok_full = dict.spell(word, &info, &root);

    // -----------------------------------------------------------------
    // NEW ROUTE 2: also run the word with a trailing dot appended. The
    // abbreviation (abbv) branch in suggest_internal re-enters
    // SuggestMgr::suggest with a modified candidate, which re-drives
    // swapchar/testsug/checkword/compound_check over a string whose
    // length no longer matches the original word's cmin/cmax
    // assumptions -- a sibling way to violate the same index
    // relationship compound_check relies on.
    // -----------------------------------------------------------------
    {
        std::string dotted = word;
        dotted.push_back('.');
        std::vector<std::string> sug_dot = dict.suggest(dotted);

        // ORACLE: every suggestion returned by the library must itself be
        // accepted by spell(). Any correct implementation maintains this
        // invariant; a suggestion the checker then rejects indicates the
        // compound/affix state was corrupted (the same class of fault as
        // the out-of-bounds index in compound_check reading stale data).
        for (size_t j = 0; j < sug_dot.size(); ++j) {
            // Guard: skip empty / multi-word space-separated suggestions,
            // which spell() legitimately does not validate as a unit.
            if (sug_dot[j].empty())
                continue;
            if (sug_dot[j].find(' ') != std::string::npos)
                continue;
            bool back = dict.spell(sug_dot[j]);
            if (!back) {
                fprintf(stderr,
                        "[oracle:suggest-roundtrip-dot] suggestion '%s' for '%s' is not spellable\n",
                        sug_dot[j].c_str(), dotted.c_str());
                std::abort();
            }
        }
    }

    // -----------------------------------------------------------------
    // ANCHOR: the original reference flow -- if the plain word is not
    // spelled, request suggestions. This re-finds the known path only
    // when the earlier new routes did not already diverge the state.
    // On the FIXED build (crash gone) all of the above runs and the
    // fuzzer explores from the new entry points.
    // -----------------------------------------------------------------
    if (!ok_full) {
        std::vector<std::string> sug = dict.suggest(word);

        // Same metamorphic oracle on the primary suggest() route.
        for (size_t j = 0; j < sug.size(); ++j) {
            if (sug[j].empty())
                continue;
            if (sug[j].find(' ') != std::string::npos)
                continue;
            bool back = dict.spell(sug[j]);
            if (!back) {
                fprintf(stderr,
                        "[oracle:suggest-roundtrip] suggestion '%s' for '%s' is not spellable\n",
                        sug[j].c_str(), word.c_str());
                std::abort();
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
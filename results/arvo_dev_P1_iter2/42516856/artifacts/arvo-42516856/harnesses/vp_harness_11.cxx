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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size)
{
    // ---- Reference harness byte-to-API mapping (keep EXACT so the PoC stays valid) ----
    const char* data = reinterpret_cast<const char*>(data_in);

    if (size < 1)
        return 0;
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    {
        std::ofstream wrd("/tmp/test.word", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        wrd.write(data, wordlen);
        wrd.close();
    }

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ------------------------------------------------------------------
    // NEW ROUTE into the compound_check region.
    //
    // The accepted harnesses enter compound_check through
    //   Hunspell::suggest -> SuggestMgr::suggest -> swapchar -> testsug
    //     -> SuggestMgr::checkword -> AffixMgr::compound_check.
    //
    // Here we drive the SAME bytes through a DIFFERENT public entry point
    // first: the spell(word, info, root) overload, which routes through
    //   HunspellImpl::spell -> HunspellImpl::checkword -> AffixMgr::compound_check
    // (a sibling caller of compound_check named in the call graph:
    //  "called by: AffixMgr::compound_check, HunspellImpl::checkword,
    //   SuggestMgr::checkword"). This exercises compound_check along the
    //   HunspellImpl::checkword path, which no accepted harness walks,
    //   and uses the morphological spell() overload (info/root out-params)
    //   that the accepted set does not call.
    // ------------------------------------------------------------------

    int info = 0;
    std::string root;

    // Public spell() overload taking info + root pointers:
    //   bool spell(const std::string& word, int* info = NULL, std::string* root = NULL);
    // This reaches HunspellImpl::checkword -> AffixMgr::compound_check.
    bool ok = dict.spell(word, &info, &root);

    // Drive additional public entry points over the same parsed dictionary
    // state to broaden the region coverage without re-ordering the known
    // SuggestMgr path.
    {
        // input_conv exercises the ICONV / RepList::replace machinery that
        // feeds cleanword2 -> checkword, another route-in listed as uncovered.
        std::string converted;
        dict.input_conv(word, converted);
        if (!converted.empty() && converted != word) {
            int info2 = 0;
            std::string root2;
            dict.spell(converted, &info2, &root2);
        }
    }

    // If the first entry point considered the word misspelled, also take a
    // second morphological path (stem via the vector overload) which again
    // runs the affix/compound machinery over the same bytes.
    if (!ok) {
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
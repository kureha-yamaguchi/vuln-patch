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

    // Keep the reference harness byte-to-API mapping EXACTLY:
    // first byte = length of the word to feed into the spell checker.
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // remainder split in half: first half -> aff, second half -> dic
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }
    {
        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE, driven on the same parsed state BEFORE the anchored call:
    // the spell(word, int* info, std::string* root) overload routes through
    // HunspellImpl::checkword -> AffixMgr::compound_check, a different edge
    // into the touched region than SuggestMgr::checkword. This exercises the
    // route-in function HunspellImpl::checkword (uncovered) and the
    // HunspellImpl::checkword -> compound_check call path.
    {
        int info = 0;
        std::string root;
        dict.spell(word, &info, &root);
    }

    // Re-entrant use: run the info-overload on a couple of derived words so
    // the compound machinery is exercised on sibling inputs through the same
    // HunspellImpl::checkword route, where the fix did not harden the path.
    if (!word.empty()) {
        int info2 = 0;
        std::string root2;
        std::string w2 = word + word;   // force longer compound candidates
        dict.spell(w2, &info2, &root2);

        int info3 = 0;
        std::string root3;
        std::string w3(word.rbegin(), word.rend());  // reversed form
        dict.spell(w3, &info3, &root3);
    }

    // ANCHOR: keep the reference harness behaviour so the recorded PoC still
    // reaches the known compound_check path via SuggestMgr::suggest.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
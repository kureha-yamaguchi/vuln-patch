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

// New route into the SuggestMgr/AffixMgr region:
//   - HunspellImpl::spellml() via a SPELLML <query> wrapper (word re-extracted
//     from <word>...</word>, dispatched to suggest/analyze along a different
//     string construction than plain suggest()); and
//   - the capitalized-input branches of suggest_internal (INITCAP/ALLCAP),
//     which funnel the same candidate bytes through capchars / mapchars /
//     replchars / doubletwochars / badcharkey -> testsug -> checkword ->
//     compound_check. These SuggestMgr edit generators are in the
//     "not yet exercised" list and are not reached by any accepted harness.
//
// The reference harness byte-to-API mapping is preserved exactly for the plain
// suggest() anchor so the recorded PoC still triggers.

static std::string build_spellml(const std::string& word) {
    // Simplified API: HunspellImpl::suggest_internal checks the SPELL_XML
    // prefix "<?xml?><query..." and dispatches to spellml(). Build a suggest
    // query embedding the fuzz-owned word verbatim.
    std::string x;
    x.reserve(word.size() + 128);
    x += "<?xml?><query type=\"suggest\"><word>";
    x += word;
    x += "</word></query>";
    return x;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    const char* data = reinterpret_cast<const char*>(u8data);

    if (size < 1)
        return 0;

    // --- Reference harness byte mapping (must match exactly to anchor PoC) ---
    int wordlen = data[0];              // first byte: word length (signed, as ref)
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;
    if (wordlen < 0)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split remainder into aff and dic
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

    // --- NEW ROUTE 1: SPELLML query path (HunspellImpl::spellml) ---------------
    // Drives the same fuzz word into suggest/analyze via a different string
    // construction (re-extracted from <word>), before the anchor.
    {
        std::string xml = build_spellml(word);
        // suggest() with a SPELL_XML-prefixed string dispatches to spellml().
        dict.suggest(xml);
    }

    // --- NEW ROUTE 2: capitalized variants -> capchars/mapchars/etc. ----------
    // Force INITCAP / ALLCAP captype so suggest_internal takes the uppercase
    // branches, exercising capchars / badcharkey generators not yet covered.
    if (!word.empty()) {
        std::string up = word;
        for (size_t i = 0; i < up.size(); ++i) {
            unsigned char c = (unsigned char)up[i];
            if (c >= 'a' && c <= 'z')
                up[i] = (char)(c - 'a' + 'A');
        }
        if (up != word && !dict.spell(up))
            dict.suggest(up);

        std::string initcap = word;
        {
            unsigned char c = (unsigned char)initcap[0];
            if (c >= 'a' && c <= 'z')
                initcap[0] = (char)(c - 'a' + 'A');
        }
        if (initcap != word && !dict.spell(initcap))
            dict.suggest(initcap);
    }

    // --- ANCHOR: original reference path (keeps the PoC reproducing) -----------
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
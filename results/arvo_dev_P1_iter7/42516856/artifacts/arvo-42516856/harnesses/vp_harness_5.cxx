/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// H4: drive the REP/MAP + compound path into
// SuggestMgr::replchars / mapchars / twowords -> checkword -> AffixMgr::compound_check.
//
// We preserve the reference harness's byte-to-API mapping so the recorded PoC
// still reaches Hunspell::suggest with the same word/aff/dic split. We then
// PREPEND fuzz-owned REP/MAP/compound headers into the .aff so that the suggest
// pass feeds substrings (whose lengths are controlled by REP/MAP table entries,
// not the input word) into compound_check -- the sibling site named in H4.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *raw, size_t rawsize) {
    const char* data = reinterpret_cast<const char*>(raw);
    size_t size = rawsize;

    if (size < 1)
        return 0;

    // --- identical byte carving to the reference harness ---
    int wordlen = data[0];              // signed, like the reference
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;
    if (wordlen < 0)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Remaining bytes split into aff / dic halves, exactly like the reference.
    size_t affsize = size / 2;
    std::string affBody(data, affsize);

    size_t dicsize = size - affsize;
    std::string dicBody(data + affsize, dicsize);

    // --- H4 scaffold: splice REP / MAP / compound directives into the aff ---
    //
    // Carve a few control bytes out of the TAIL of the aff body so that the PoC's
    // leading aff bytes (which shape cpdmin / SET / etc. for the anchored crash)
    // are left untouched at the front. The fuzzer can then mutate these tail
    // bytes to vary the REP/MAP entry lengths.
    unsigned char c0 = 0, c1 = 0, c2 = 0, c3 = 0;
    {
        size_t n = affBody.size();
        if (n >= 1) c0 = (unsigned char)affBody[n - 1];
        if (n >= 2) c1 = (unsigned char)affBody[n - 2];
        if (n >= 3) c2 = (unsigned char)affBody[n - 3];
        if (n >= 4) c3 = (unsigned char)affBody[n - 4];
    }

    // Derive REP/MAP entry fragments from control bytes and the word itself.
    // Keep them short ASCII so the aff parser accepts the lines.
    auto frag = [](unsigned char v, char base) -> std::string {
        int len = (v % 4) + 1;              // 1..4 chars
        std::string s;
        for (int i = 0; i < len; ++i)
            s.push_back((char)(base + ((v + i) % 20)));
        return s;
    };

    std::string repFrom = frag(c0, 'a');
    std::string repTo   = frag(c1, 'a');       // differing length drives substring length
    std::string mapSet  = frag(c2, 'a');
    // second map alt uses the word's own characters where possible
    std::string mapAlt;
    {
        int len = (c3 % 4) + 1;
        for (int i = 0; i < len; ++i) {
            char ch = (word.empty() ? (char)('a' + (c3 % 20))
                                    : word[(size_t)i % word.size()]);
            if (ch < 0x20 || ch == 0x7f) ch = 'a';
            mapAlt.push_back(ch);
        }
    }

    std::ostringstream aff;
    // Head: compounding directives so first-word lookup can succeed and
    // execution descends into compound_check from the suggest cpdsuggest pass.
    aff << "COMPOUNDMIN 1\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "COMPOUNDBEGIN B\n";
    aff << "COMPOUNDEND C\n";
    aff << "ONLYMAXDIFF 0\n";
    aff << "MAXCPDSUGS 100\n";
    aff << "CHECKCOMPOUNDREP\n";

    // REP table: substrings replaced here feed replchars -> checkword.
    aff << "REP 2\n";
    aff << "REP " << repFrom << " " << repTo << "\n";
    aff << "REP " << (repTo.empty() ? std::string("x") : repTo)
        << " " << (repFrom.empty() ? std::string("y") : repFrom) << "\n";

    // MAP table: related-char sets drive mapchars -> checkword with rebuilt words.
    aff << "MAP 1\n";
    aff << "MAP " << mapSet << mapAlt << "\n";

    // Append the fuzz-owned aff body (contains the PoC's original directives).
    aff << affBody;

    // --- dic: provide stems carrying the compound flags so lookups succeed ---
    std::ostringstream dic;
    dic << "6\n";
    dic << "ab/A\n";
    dic << "cd/A\n";
    dic << (repFrom.empty() ? std::string("ef") : repFrom) << "/AB\n";
    dic << (repTo.empty()   ? std::string("gh") : repTo)   << "/AC\n";
    dic << (mapSet.empty()  ? std::string("ij") : mapSet)  << "/A\n";
    dic << (mapAlt.empty()  ? std::string("kl") : mapAlt)  << "/A\n";
    // Append fuzz-owned dic body (may add more stems / junk lines).
    dic << dicBody;

    std::string affStr = aff.str();
    std::string dicStr = dic.str();

    {
        std::ofstream a("/tmp/test.aff",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        a.write(affStr.data(), affStr.size());
    }
    {
        std::ofstream d("/tmp/test.dic",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        d.write(dicStr.data(), dicStr.size());
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Same anchored call sequence as the reference harness: spell then suggest.
    // On the PoC this reaches the compound_check crash via the suggest pass;
    // with the spliced REP/MAP/compound scaffold the fuzzer can also drive
    // replchars/mapchars/twowords substrings into compound_check (H4).
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
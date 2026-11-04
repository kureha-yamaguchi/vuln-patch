/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

// H4 route: drive the same PoC bytes through the morphological / stemming
// public entry points (Hunspell::analyze, Hunspell::stem) which reach the
// compound-check region via HunspellImpl::checkword along a path the suggest()
// set never walked, and prepend REP/MAP scaffold so replchars/mapchars/twowords
// feed split substrings into compound_check.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // ---- identical byte-to-API mapping as the reference harness ----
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

    // Build the .aff: prepend REP/MAP + compounding scaffold so the
    // replchars/mapchars/twowords substring routes into compound_check are live,
    // then splice the fuzz bytes verbatim so the original aff dialect still parses.
    std::string affbody(data, affsize);
    std::string dicbody(data + affsize, dicsize);

    std::string aff;
    aff += "SET ISO8859-1\n";
    aff += "TRY abcdefghijklmnopqrstuvwxyz\n";
    aff += "COMPOUNDMIN 1\n";
    aff += "COMPOUNDFLAG A\n";
    aff += "ONLYMAXDIFF 1\n";
    aff += "MAXCPDSUGS 100\n";
    aff += "REP 2\n";
    aff += "REP a b\n";
    aff += "REP ab c\n";
    aff += "MAP 2\n";
    aff += "MAP aeiou\n";
    aff += "MAP bcd\n";
    aff += affbody;

    {
        std::ofstream affs("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        affs.write(aff.data(), (std::streamsize)aff.size());
    }
    {
        std::ofstream dics("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dics.write(dicbody.data(), (std::streamsize)dicbody.size());
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE FIRST: morphological / stemming entry points reach
    // HunspellImpl::checkword -> AffixMgr::compound_check (and the morph twin)
    // via a dispatch the suggest()-based harnesses never exercise.
    // Run these on the fixed build before the anchored suggest so the fuzzer
    // explores the new route.
    {
        std::vector<std::string> a = dict.analyze(word);
        (void)a;
        std::vector<std::string> s = dict.stem(word);
        (void)s;
    }

    // Also drive stem over the analysis of the word, re-entering the region
    // with library-owned strings of differing lengths (H4-flavoured substrings).
    {
        std::vector<std::string> a2 = dict.analyze(word);
        for (size_t i = 0; i < a2.size() && i < 8; ++i) {
            std::vector<std::string> st = dict.stem(a2[i]);
            (void)st;
        }
    }

    // ANCHOR LAST: keep the reference harness's own suggest path so the recorded
    // PoC still reaches the known site on the vulnerable build.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>

// H4: drive the fuzzed word/aff/dic through REP/MAP tables + compounding so
// SuggestMgr::replchars / mapchars / twowords build split/replaced substrings
// that are handed to SuggestMgr::checkword -> AffixMgr::compound_check.
//
// NEW ROUTE: besides spell()/suggest(), this harness drives the SAME parsed
// state through Hunspell::analyze() and Hunspell::stem() -- public entry points
// that no accepted harness in this set calls, reaching compound_check_morph and
// the morphological twin of the crashing split/index logic.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    // Keep the reference harness's byte-to-API mapping EXACTLY, but read the
    // length byte as UNSIGNED so a high first byte cannot produce a negative
    // (and thus huge size_t) word length inside the harness itself.
    size_t wordlen = static_cast<unsigned char>(data[0]);
    const char* p = reinterpret_cast<const char*>(data) + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    rem -= wordlen;

    // Split the remainder into aff and dic, same as the reference harness.
    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;

    // Build the aff IN THE HARNESS: prepend a REP/MAP + compounding scaffold so
    // the fuzzer starts inside the dialect that routes through replchars/mapchars
    // and twowords, then splice the fuzz-owned aff bytes after it.
    std::string affbody(p, affsize);
    std::string dicbody(p + affsize, dicsize);

    std::string aff;
    aff += "SET UTF-8\n";
    aff += "TRY esianrtolcdugmphbyfvkwzESIANRTOLCDUGMPHBYFVKWZ'\n";
    // REP table: entries that make replchars hand substrings of fuzz-chosen
    // length to checkword -> compound_check.
    aff += "REP 3\n";
    aff += "REP a bb\n";
    aff += "REP bb a\n";
    aff += "REP x y\n";
    // MAP table: related-char sets driving mapchars.
    aff += "MAP 2\n";
    aff += "MAP ao\n";
    aff += "MAP ei\n";
    // Compounding so compound_check is reached for the generated candidates.
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDBEGIN B\n";
    aff += "COMPOUNDMIN 1\n";
    aff += "CHECKCOMPOUNDREP\n";
    aff += "CHECKCOMPOUNDTRIPLE\n";
    // simplified checkcompoundpattern replacement branch (scpd>0)
    aff += "CHECKCOMPOUNDPATTERN 1\n";
    aff += "CHECKCOMPOUNDPATTERN aa b\n";
    // Append the fuzz-owned aff bytes so the fuzzer can still mutate the dialect
    // and so the recorded PoC's aff content continues to flow into the parser.
    aff += affbody;

    // Dic: a small compound-capable stem set plus the fuzz-owned dic content.
    std::string dic;
    dic += "4\n";
    dic += "a/AB\n";
    dic += "b/AB\n";
    dic += "aa/AB\n";
    dic += "bb/AB\n";
    dic += dicbody;

    {
        std::ofstream afff("/tmp/test.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), static_cast<std::streamsize>(aff.size()));
    }
    {
        std::ofstream dicf("/tmp/test.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), static_cast<std::streamsize>(dic.size()));
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Primary route (anchor): spell then suggest, driving the fuzzed word
    // through replchars/mapchars/twowords -> checkword -> compound_check.
    if (!dict.spell(word)) {
        dict.suggest(word);
    }

    // NEW ROUTE: morphological analysis and stemming on the SAME parsed state.
    // These public entry points are not called by any accepted harness and
    // reach the morphological split/index logic (compound_check_morph) which
    // makes the same cmin/cmax/word[i+/-1] assumptions as compound_check.
    dict.analyze(word);
    dict.stem(word);

    // Also drive the fuzz-owned aff content through the word unchanged, to let
    // REP/MAP substring candidates of differing lengths reach compound_check
    // even when the original word itself spells correctly.
    if (!word.empty()) {
        std::string w2 = word + word;   // force two-word / compound split paths
        dict.suggest(w2);
        dict.analyze(w2);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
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

// H8: SuggestMgr::ngsuggest route.
//
// Reference mapping is preserved EXACTLY so the recorded PoC still drives the
// anchored suggest() -> ... -> compound_check path:
//   byte[0]              = word length
//   next wordlen bytes   = the spell-checked word (fuzzer owns this)
//   remaining bytes      = split in half into .aff and .dic
//
// The DIVERGENCE for this harness: we build a SECOND dictionary whose .aff has
// an ngram-enabling header (MAXNGRAMSUGS + compound flags) prepended, so that
// SuggestMgr::ngsuggest is taken for the same fuzzed word. The fuzzer owns the
// trailing aff/dic bytes, so it can still steer the compound/checkcpdtable
// state that feeds compound_check, while entering it through the ngram engine.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *idata, size_t isize) {
    const char *data = reinterpret_cast<const char *>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    // --- identical byte-to-API mapping to the reference harness ---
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

    const char *affdata = data;
    const char *dicdata = data + affsize;

    // ---- Path A: reference container (anchors the recorded PoC) ----
    try {
        std::ofstream aff("/tmp/h8a.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(affdata, affsize);
        aff.close();

        std::ofstream dic("/tmp/h8a.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(dicdata, dicsize);
        dic.close();

        Hunspell dict("/tmp/h8a.aff", "/tmp/h8a.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    } catch (...) {
        // library may throw on malformed dictionaries; mirror reference behavior
    }

    // ---- Path B: ngram-enabled container (new route into ngsuggest) ----
    // Prepend an aff header that turns on ngram suggestion and compound flags,
    // then splice the fuzzed aff bytes after it so the fuzzer still controls
    // the checkcpdtable / compound state that reaches compound_check.
    try {
        static const char kNgramAffHeader[] =
            "SET UTF-8\n"
            "MAXNGRAMSUGS 10\n"
            "MAXDIFF 5\n"
            "ONLYMAXDIFF\n"
            "COMPOUNDMIN 1\n"
            "COMPOUNDFLAG A\n"
            "COMPOUNDBEGIN B\n"
            "COMPOUNDEND C\n"
            "CHECKCOMPOUNDPATTERN 1\n"
            "x y z\n";

        std::ofstream aff("/tmp/h8b.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(kNgramAffHeader, sizeof(kNgramAffHeader) - 1);
        aff.write(affdata, affsize);
        aff.close();

        // Build a small dic that references the compound flags so the ngram
        // engine has candidate stems to run through the compound check, then
        // append the fuzzer-owned dic bytes.
        static const char kNgramDicHeader[] =
            "4\n"
            "aa/ABC\n"
            "bb/ABC\n"
            "cc/ABC\n"
            "dd/ABC\n";

        std::ofstream dic("/tmp/h8b.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(kNgramDicHeader, sizeof(kNgramDicHeader) - 1);
        dic.write(dicdata, dicsize);
        dic.close();

        Hunspell dict2("/tmp/h8b.aff", "/tmp/h8b.dic");

        // Drive the SAME fuzzed word through the ngram-enabled dictionary.
        // suggest() will route via SuggestMgr::suggest -> ngsuggest (ngram
        // engine) -> candidate check -> compound_check.
        if (!dict2.spell(word))
            dict2.suggest(word);

        // Also exercise a non-covered-ordering sibling entry: feed a slightly
        // mutated (shorter) candidate so ngsuggest produces near-boundary
        // candidates that push cmax toward the length edge in compound_check.
        if (word.size() > 1) {
            std::string shortw = word.substr(0, word.size() - 1);
            if (!dict2.spell(shortw))
                dict2.suggest(shortw);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
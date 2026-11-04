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

// Open a different route into the compound_check region:
//  - build the aff/dic from the fuzzed bytes (same byte->file mapping as the
//    reference harness so the recorded PoC stays a valid seed),
//  - then additionally load a SECOND dictionary at runtime via add_dic()
//    (a public entry point no accepted harness drives),
//  - and drive the same fuzzed word through add_dic-augmented suggest() as well
//    as through analyze()/generate(), which reach the affix/compound machinery
//    along paths the plain-constructor harness does not exercise.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    // use first byte as len of following word to feed into the spell checking
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    // take the rest and split into two, to make aff and dic
    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
        dic.close();
    }

    // Also materialise a second dictionary file (the dic half again) so we can
    // exercise the runtime add_dic() route, which merges an additional
    // HashMgr into the running engine before suggest() is called.
    {
        std::ofstream dic2("/tmp/test2.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic2.write(p + affsize, dicsize);
        dic2.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: load a second dictionary at runtime. This puts multiple
    // HashMgrs into m_HMgrs, so the compound/affix checks run across a
    // different dictionary layout than the constructor-only harness.
    dict.add_dic("/tmp/test2.dic");

    // Drive the fuzzed word into the region through several public entry
    // points. analyze()/generate() return by value in this API version.
    std::vector<std::string> analysis = dict.analyze(word);

    // generate(word, example) reaches the affix generation/compound machinery
    // using the first analysis result (if any) as the model word.
    if (!analysis.empty()) {
        (void)dict.generate(word, analysis.front());
    }

    // suffix_suggest returns by value in this API version.
    (void)dict.suffix_suggest(word);

    // Anchor: the suggest() path that reaches compound_check. Running it after
    // add_dic() means on the fixed build the whole multi-dictionary route is
    // explored; on the vulnerable build the PoC still reaches the known site.
    if (!dict.spell(word)) {
        std::vector<std::string> sugg = dict.suggest(word);

        // Re-entrant use: feed a suggestion back through suggest(), driving the
        // region a second time with engine-produced input.
        if (!sugg.empty()) {
            (void)dict.suggest(sugg.front());
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
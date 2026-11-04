/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>

// H4: HashMgr::free_table (alias-sharing condition).
// Route: construct Hunspell from fuzzed aff/dic, then call add_with_affix(word, example)
// where example references an alias vector containing the ONLYUPCASEFLAG sentinel.
// The new hentry may share dp->astr, so free_table deletes it once and ~HashMgr
// deletes aliasf[] again -> double free. We drive the add_with_affix route (a
// project function not exercised by the anchor path) before destruction.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

    // use first byte as len of following word to feed into the spell checking
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // take the rest and split into two, to make aff and dic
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

    // Drive the new route: add_with_affix registers a word that shares the
    // affix/alias flag vector of an existing dictionary word. If that shared
    // vector carries the ONLYUPCASEFLAG sentinel (via a sentinel-bearing AF
    // alias), free_table misattributes ownership.
    // Use the fuzzer-owned word itself as the "example" so the alias-bearing
    // dictionary entry becomes the owner being shared.
    if (!word.empty()) {
        // Query stemming/analysis through public vector-returning overloads so
        // the parsed state is exercised before destruction.
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;

        std::vector<std::string> ana = dict.analyze(word);
        (void)ana;

        // The core new route: share flag vectors between a new hidden entry
        // and an existing alias-bearing entry.
        dict.add_with_affix(word, word);

        // Also exercise plain add / remove, which manipulate the same
        // ownership bookkeeping that free_table relies on.
        dict.add(word);
        dict.remove(word);
    }

    // Anchor behaviour from the reference harness.
    if (!dict.spell(word))
        dict.suggest(word);

    // Destruction of 'dict' here reaches ~Hunspell -> ~HunspellImpl -> ~HashMgr
    // -> free_table, the crash region.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
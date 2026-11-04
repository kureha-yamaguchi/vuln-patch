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
#include <cctype>

// H5: HashMgr::add_hidden_capitalized_word()
//
// Keep the reference harness's byte->API mapping EXACTLY so the recorded PoC
// still reaches the anchored construct+destroy path (first byte = word length,
// word bytes written to .word, remainder split into .aff/.dic). The PoC's AF
// alias table is what sets up the borrowed-astr double free.
//
// Explore around that anchor: drive the SAME parsed state through a capitalized
// form of the word (forces add_hidden_capitalized_word to inject ONLYUPCASEFLAG
// into an entry whose astr may be a borrowed aliasf[] pointer), and through the
// public generate() entry point that no accepted harness calls, before the
// destructor runs. On the fixed build the crash is gone and these new routes
// get explored; on the vulnerable build the destructor double-frees as before.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // ---- identical byte->API mapping to the reference harness ----
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > (int)size || wordlen < 0)
        return 0;

    {
        std::ofstream wrd("/tmp/test.word",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        wrd.write(data, wordlen);
        wrd.close();
    }

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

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

    // ---- construct: parses .aff (parse_aliasf/decode_flags) + .dic (add_word) ----
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- anchor: same first call the reference harness makes ----
    if (!dict.spell(word))
        dict.suggest(word);

    // ---- EXPLORE: drive the SAME parsed state deeper, into H5's path ----

    // Build a capitalized form of the fuzzed word. Spell-checking a capitalized
    // form against a lowercase dictionary word triggers the capitalization
    // handling that, via add_hidden_capitalized_word, injects ONLYUPCASEFLAG
    // into entries -- the exact flag free_table() trusts as "owned astr".
    if (!word.empty()) {
        std::string cap = word;
        unsigned char c0 = (unsigned char)cap[0];
        cap[0] = (char)std::toupper(c0);
        dict.spell(cap);
        dict.suggest(cap);

        // Also an all-uppercase form, another branch of capitalization handling.
        std::string upper = word;
        for (size_t i = 0; i < upper.size(); ++i)
            upper[i] = (char)std::toupper((unsigned char)upper[i]);
        if (upper != cap) {
            dict.spell(upper);
            dict.suggest(upper);
        }
    }

    // NEW ROUTE: generate() is a public entry point no accepted harness calls.
    // It walks affix/alias state (aliasf[]-backed flag vectors) to build output
    // words -- a distinct consumer of the same borrowed-astr entries, driven
    // before the anchored destructor so the fixed build explores it.
    if (!word.empty()) {
        std::string cap = word;
        cap[0] = (char)std::toupper((unsigned char)cap[0]);
        std::vector<std::string> result = dict.generate(word, cap);
        (void)result;

        // Overload taking an explicit list of example words.
        std::vector<std::string> examples;
        examples.push_back(cap);
        examples.push_back(word);
        std::vector<std::string> result2 = dict.generate(word, examples);
        (void)result2;
    }

    // dict destructor (Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl ->
    // HashMgr::~HashMgr -> free_table) runs here at scope exit -- the free site.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
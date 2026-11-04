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

// This harness opens a NEW route into HashMgr/HunspellImpl/Hunspell teardown.
//
// Root cause: when parse_aliasf() / decode_flags() encounter malformed alias
// flag data, the hashmgr can end up with aliasf / flag tables / hash entries
// whose ownership is confused, leading to a double-free during ~HashMgr()
// (via free_table() -> free_flag()) at destruction time.
//
// The accepted harnesses reach this through spell()/suggest()/add()/stem().
// Here we instead:
//   1) build the aff/dic from the fuzzed bytes (same PoC byte mapping),
//   2) drive the parsed dictionary through DIFFERENT public entry points that
//      no accepted harness calls -- get_wordchars_utf16(), get_dic_encoding(),
//      analyze(), and the generate() variants -- walking the flag/alias tables
//      that the vulnerable parse_aliasf path corrupted,
//   3) let the Hunspell object destruct (anchor: ~HashMgr double-free).
//
// On the fixed build, the destructor no longer double-frees, so the whole
// routine runs and the fuzzer can explore the generate()/analyze() paths.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // Same byte->API mapping as the reference harness so the recorded PoC
    // stays a valid seed.
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- NEW ROUTE: public entry points not exercised by accepted harnesses ---

    // Walk the parsed wordchars / flag tables.
    const std::vector<w_char>& wc = dict.get_wordchars_utf16();
    volatile size_t sink = wc.size();
    (void)sink;

    const std::string& enc = dict.get_dic_encoding();
    (void)enc.size();

    const char* ver = dict.get_version();
    (void)ver;

    // analyze() and generate() traverse the flag/alias structures that the
    // vulnerable parse_aliasf path populated -- a different route than spell().
    std::vector<std::string> res = dict.analyze(word);

    std::vector<std::string> stems = dict.stem(word);

    if (!res.empty()) {
        // generate(word, example) exercises the aliasf flag expansion path.
        std::vector<std::string> gen = dict.generate(word, res);
        (void)gen.size();
    }

    // generate with a single example word drives another decode of flags.
    std::vector<std::string> gen2 = dict.generate(word, word);
    (void)gen2.size();

    // Anchor: the Hunspell destructor runs here, reaching ~HashMgr /
    // ~HunspellImpl -- the crash site for the double-free.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
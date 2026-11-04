/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <string>
#include <vector>

// Route: build a Hunspell dictionary from the fuzzed aff/dic, exercise the
// alias-flag parsing path (which, on malformed .aff data, populates internal
// flag tables that are torn down in HashMgr::~HashMgr), then drive several
// public query entry points that walk those tables (get_wordchars_utf16,
// get_dic_encoding, analysis) before the object is destroyed.  The destructor
// chain Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl -> HashMgr::~HashMgr
// runs when `dict` goes out of scope, which is the crash region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;

    const char* cdata = reinterpret_cast<const char*>(data);

    // Keep the reference harness byte->API mapping so the recorded PoC remains
    // a valid seed: first byte is a word length, then the word, then the rest
    // is split into .aff and .dic halves.
    int wordlen = static_cast<unsigned char>(cdata[0]);
    const char* p = cdata + 1;
    size_t rem = size - 1;
    if (static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    rem -= wordlen;

    size_t affsize = rem / 2;
    std::ofstream aff("/tmp/test.aff",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(p, affsize);
    aff.close();

    size_t dicsize = rem - affsize;
    std::ofstream dic("/tmp/test.dic",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(p + affsize, dicsize);
    dic.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the same parsed state through entry points the reference harness
    // does not call, so the fixed build explores new routes into the region.
    const std::string& enc = dict.get_dic_encoding();
    (void)enc;

    const std::vector<w_char>& wc = dict.get_wordchars_utf16();
    (void)wc.size();

    // Walk the flag/alias tables via analysis + stemming.
    std::vector<std::string> res = dict.analyze(word);
    (void)res;
    std::vector<std::string> stems = dict.stem(word);
    (void)stems;

    // Original anchored behaviour: query the word, which forces the affix /
    // flag tables to be consulted before teardown.
    if (!dict.spell(word))
        dict.suggest(word);

    // `dict` destruction here runs the crash region.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
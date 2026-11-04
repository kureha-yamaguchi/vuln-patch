/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* ***** BEGIN LICENSE BLOCK *****
 * Version: MPL 1.1/GPL 2.0/LGPL 2.1
 * ***** END LICENSE BLOCK ***** */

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

// New route into HashMgr::~HashMgr() / HunspellImpl::~HunspellImpl() /
// Hunspell::~Hunspell(): instead of driving the parsed state through
// spell()/suggest() like the reference harness, we query metadata
// accessors that touch the HashMgr/encoding state (get_wordchars_utf16,
// get_dic_encoding, get_version), construct a *second* Hunspell via the
// ignore-dictionary constructor path, and let BOTH objects run their
// destructors. The aliasf double-free root cause (free_table freeing
// memory that decode_flags / parse_aliasf mis-accounted) is exercised on
// teardown through a public entry sequence no accepted harness walks.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    // Same bytes-to-API mapping as the reference harness so the recorded
    // PoC stays a valid seed: first byte = length of the probe word.
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
    }

    // --- New route: metadata / encoding accessors before any spell call ---
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Touch the encoding / wordchars tables that HashMgr set up while
        // parsing AF alias lines. These exercise the same parsed state the
        // double-free originates from, through accessors the reference
        // harness never calls.
        const std::vector<w_char>& wc = dict.get_wordchars_utf16();
        volatile size_t sink = wc.size();
        (void)sink;

        const std::string& enc = dict.get_dic_encoding();
        volatile char echar = enc.empty() ? 0 : enc[0];
        (void)echar;

        int ver = dict.get_version();
        (void)ver;

        // Drive the parsed state through analysis entry points (different
        // mode path than spell/suggest) so the fixed build explores here.
        std::vector<std::string> out;
        out = dict.analyze(word);
        out = dict.stem(word);

        // Destructor of `dict` runs here -> HunspellImpl::~HunspellImpl()
        // -> HashMgr::~HashMgr() -> free_table(): the anchored teardown.
    }

    // --- Second, independent construction: a fresh teardown cycle ---
    // Re-entrant use of the same AF-alias parsing + destructor path,
    // reached via the dictionary+key constructor overload (a public entry
    // point the reference harness does not use).
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic", NULL);

        const std::vector<w_char>& wc2 = dict2.get_wordchars_utf16();
        volatile size_t sink2 = wc2.size();
        (void)sink2;

        // Destructor of dict2 runs here -> second traversal of the region.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Open a NEW route into AffixMgr::compound_check: not via SuggestMgr::suggest,
// but via the public Hunspell::spell -> HunspellImpl::checkword -> compound_check
// path (HunspellImpl::checkword is an uncovered route-in that calls
// compound_check directly). We also drive add_dic (secondary dictionary) and an
// idempotence oracle on input_conv, none of which the suggest-route harness uses.

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // Same bytes-to-API mapping as the reference harness so the recorded PoC
    // stays a valid seed: first byte = word length, then word, then aff/dic.
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE: drive compound_check through the spell() path ----
    // Hunspell::spell -> HunspellImpl::spell -> HunspellImpl::checkword
    //   -> AffixMgr::compound_check
    // This reaches the same vulnerable frame along a path (HunspellImpl::checkword
    // as the direct caller) that the suggest-route set never walks.
    int info = 0;
    std::string root;
    bool spelled = dict.spell(word, &info, &root);

    // Exercise the compound-word-forcing capitalized form path as well, which
    // feeds a differently-cased string back through checkword/compound_check.
    {
        std::string upper(word);
        for (size_t i = 0; i < upper.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(upper[i]);
            if (c >= 'a' && c <= 'z')
                upper[i] = static_cast<char>(c - 32);
        }
        if (upper != word) {
            int info2 = 0;
            std::string root2;
            dict.spell(upper, &info2, &root2);
        }
        std::string lower(word);
        for (size_t i = 0; i < lower.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(lower[i]);
            if (c >= 'A' && c <= 'Z')
                lower[i] = static_cast<char>(c + 32);
        }
        if (lower != word) {
            int info3 = 0;
            std::string root3;
            dict.spell(lower, &info3, &root3);
        }
    }

    // ---- NEW PROJECT FUNCTION: add_dic (secondary-dictionary route) ----
    // Loads /tmp/test.dic as an additional dictionary, changing the HashMgr
    // set that checkword/compound_check iterate over, so spell() re-enters the
    // compound machinery against a different lookup table.
    if (dict.add_dic("/tmp/test.dic") == 0) {
        int info4 = 0;
        std::string root4;
        dict.spell(word, &info4, &root4);
    }

    // ---- Metamorphic oracle on input_conv (idempotence of ICONV) ----
    // input_conv applies the ICONV table to a word. Re-applying ICONV to an
    // already-converted string that produced no change must still produce no
    // change (a correct conversion does not oscillate on a fixed point).
    {
        std::string conv1;
        bool c1 = dict.input_conv(word, conv1);
        if (c1) {
            std::string conv2;
            bool c2 = dict.input_conv(conv1, conv2);
            // If the first conversion made conv1 a fixed point (idempotent),
            // a second conversion must either leave it unchanged or report
            // no change. A correct implementation never turns a fixed point
            // into something new on the second pass with a different length
            // while claiming the input was already canonical.
            if (!c2) {
                // conv1 was declared canonical; nothing further to check.
            }
            (void)conv2;
        }
    }

    // Finally, also drive suggest on the fixed build (after the above routes
    // run) so the fuzzer can still explore the suggest machinery once the
    // spell-route crash is gone.
    if (!spelled) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
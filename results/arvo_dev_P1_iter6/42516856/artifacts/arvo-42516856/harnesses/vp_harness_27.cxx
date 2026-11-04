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

/*
 * H8 variant: SuggestMgr::suggest (complexprefixes branch).
 *
 * Route-in: Hunspell::suggest(word) with a .aff that contains COMPLEXPREFIXES
 * plus compounding.  With COMPLEXPREFIXES the word is reversed into w2 before
 * the candidate generators (swapchar/longswapchar/forgotchar/...) feed
 * checkword(cpdsuggest=1) -> compound_check.  The reversed buffer has the same
 * length as the original word, so the same past-the-end read on the candidate
 * buffer that was reported at affixmgr.cxx:1874 can still fire, but reached on
 * a different branch that a fix on the straight (non-reversed) path may miss.
 *
 * We preserve the reference harness's byte-to-API mapping for the PoC:
 *   byte 0        -> word length
 *   next wordlen  -> the word passed to spell()/suggest()
 *   remainder     -> split in half into .aff and .dic
 * but we PREPEND a fixed "COMPLEXPREFIXES\n" header into the .aff so the
 * library starts inside the complexprefixes dialect.  The fuzzer still owns the
 * rest of the aff/dic and the word, so the controlling fields (COMPOUNDMIN,
 * CHECKCOMPOUNDPATTERN, encoding, compound flags, word length) are left for
 * libFuzzer to drive across their whole range.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *idata, size_t size) {
    const char* data = reinterpret_cast<const char*>(idata);

    if (size < 1)
        return 0;

    // use first byte as len of following word to feed into the spell checking
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // take the rest and split into two, to make aff and dic
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    // Scaffold: force the complexprefixes dialect by prepending a header line.
    // The fuzzer-controlled affix bytes follow, so all compound/pattern/
    // encoding settings remain reachable through mutation.
    static const char kHeader[] = "COMPLEXPREFIXES\n";

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(kHeader, sizeof(kHeader) - 1);
        if (affsize)
            aff.write(data, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        if (dicsize)
            dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the same word through the complexprefixes suggest path.
    // This mirrors the reference harness's call shape (spell then suggest),
    // but now the word is reversed before candidate generation and
    // compound_check, exercising the H8 branch.
    if (!dict.spell(word)) {
        std::vector<std::string> slst = dict.suggest(word);

        // EXPLORE: re-drive the already-parsed state (same Hunspell instance,
        // complexprefixes + compounding) through the morphological twin and the
        // reversed-candidate path once more, so that on the FIXED build the
        // whole harness keeps opening routes after the known crash is gone.
        std::vector<std::string> an = dict.analyze(word);
        std::vector<std::string> st = dict.stem(word);
        (void)an;
        (void)st;

        // Feed each produced suggestion back through suggest() to re-enter the
        // complexprefixes reverse/compound_check loop with reversed-length
        // candidates that differ from the original word.
        for (size_t j = 0; j < slst.size() && j < 8; ++j) {
            if (!dict.spell(slst[j]))
                dict.suggest(slst[j]);
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
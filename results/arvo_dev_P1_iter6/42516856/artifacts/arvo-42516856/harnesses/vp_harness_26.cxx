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

/*
 * H8: SuggestMgr::suggest (complexprefixes branch).
 *
 * Route: Hunspell::suggest(word) with COMPLEXPREFIXES in the .aff plus
 * compounding. With COMPLEXPREFIXES set, SuggestMgr::suggest() reverses the
 * word into w2 (reverseword / reverseword_utf) and then drives the reversed
 * buffer through the same candidate generators -> testsug -> checkword(cpdsuggest=1)
 * -> AffixMgr::compound_check. The reversed buffer has the same length as the
 * original, so the identical past-the-end read on the candidate buffer applies,
 * reached on a DIFFERENT branch than the recorded PoC (which took the plain,
 * non-reversed path through swapchar).
 *
 * We own the .aff header: we unconditionally prepend COMPLEXPREFIXES plus
 * compound-driving scaffold (COMPOUNDFLAG, CHECKCOMPOUNDPATTERN,
 * CHECKCOMPOUNDTRIPLE, SIMPLIFIEDTRIPLE, COMPOUNDMIN) so the fuzzer starts
 * inside the right dialect. The remaining fuzz bytes own the word, the rest of
 * the aff body, and the whole dic, keeping the reference harness's
 * bytes-to-API mapping (first byte = word length, then word, then aff/dic
 * split) so the recorded PoC remains a valid seed.
 */

static const char *kAffPrelude =
    "SET UTF-8\n"
    "COMPLEXPREFIXES\n"
    "COMPOUNDMIN 1\n"
    "COMPOUNDFLAG A\n"
    "CHECKCOMPOUNDTRIPLE\n"
    "SIMPLIFIEDTRIPLE\n"
    "CHECKCOMPOUNDPATTERN 1\n"
    "CHECKCOMPOUNDPATTERN abc xyzw\n";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Same mapping as the reference harness: first byte is word length.
    int wordlen = data[0];
    const uint8_t *p = data + 1;
    size_t rem = size - 1;

    if (wordlen < 0 || (size_t)wordlen > rem)
        return 0;

    std::string word((const char *)p, (size_t)wordlen);
    p += wordlen;
    rem -= wordlen;

    // Split the remainder into aff-body and dic, like the reference harness.
    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;

    // Build the .aff file: our fixed COMPLEXPREFIXES + compound scaffold,
    // then splice the fuzzer-owned aff body.
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(kAffPrelude, (std::streamsize)std::strlen(kAffPrelude));
        if (affsize)
            aff.write((const char *)p, (std::streamsize)affsize);
        aff.put('\n');
        aff.close();
    }

    // Build the .dic file. Prepend a small valid header + a couple of stems
    // carrying the compound flag A so first-part lookups can succeed, then
    // splice the fuzzer-owned dic bytes.
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        static const char *dicHeader =
            "4\n"
            "a/A\n"
            "b/A\n"
            "abc/A\n"
            "xyzw/A\n";
        dic.write(dicHeader, (std::streamsize)std::strlen(dicHeader));
        if (dicsize)
            dic.write((const char *)(p + affsize), (std::streamsize)dicsize);
        dic.put('\n');
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the complexprefixes suggestion route: suggest() with
    // COMPLEXPREFIXES reverses the word and runs it through compound_check
    // via the cpdsuggest path. Run spell() first (cheap) then always call
    // suggest() so we exercise the reversed-buffer branch regardless of
    // whether the word happened to be recognized.
    (void)dict.spell(word);
    std::vector<std::string> sug = dict.suggest(word);

    // Also exercise the abbreviation variant (word + '.') which takes a
    // second pass through SuggestMgr::suggest on the reversed buffer.
    if (!word.empty()) {
        std::string word2 = word;
        word2.push_back('.');
        (void)dict.suggest(word2);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
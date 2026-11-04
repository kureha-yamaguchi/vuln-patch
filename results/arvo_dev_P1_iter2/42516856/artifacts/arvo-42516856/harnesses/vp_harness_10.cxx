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

/*
 * Root cause under analysis: AffixMgr::compound_check walks string indices
 * (cmin..cmax, plus UTF-8 continuation skipping and scpd pattern-replacement
 * length changes) and reads word[i] / st[i] without a hard bound against the
 * actual buffer, producing a heap-buffer-overflow READ.
 *
 * The already-walked route reached compound_check via
 *     SuggestMgr::suggest -> swapchar -> testsug -> SuggestMgr::checkword.
 *
 * This harness opens the OTHER caller of compound_check:
 *     HunspellImpl::checkword  (src/hunspell/hunspell.cxx:780)
 * which is reached from the spell() path, NOT the SuggestMgr path. We drive
 * the fuzzed word through spell() first (compound_check via HunspellImpl::
 * checkword), and we additionally mutate the live dictionary at runtime with
 * the uncovered public entry points add() / add_with_affix() / remove(), so
 * the compound/affix tables are re-derived under fuzzer control before the
 * word is re-checked. Only afterwards do we fall through to suggest().
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char *d = reinterpret_cast<const char *>(data);

    // Keep the reference harness's bytes->API mapping so the recorded PoC
    // remains a valid seed: first byte is the word length.
    int wordlen = static_cast<unsigned char>(d[0]);
    ++d;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(d, wordlen);
    d += wordlen;
    size -= wordlen;

    // Split the remainder into aff and dic.
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(d, affsize);
        aff.close();
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(d + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE: mutate the live dictionary via uncovered public API ----
    // add() / add_with_affix() / remove() re-derive the word tables and feed
    // new entries (possibly carrying compound/affix flags) that compound_check
    // will subsequently index into. This is a call sequence no accepted
    // harness performs before entering the region.
    if (!word.empty()) {
        // Derive a second, flag-bearing word from the fuzzed bytes so the
        // compound machinery has an extra stem to combine against.
        std::string affixWord = word;
        if (affixWord.size() > 1)
            affixWord.push_back(affixWord[0]);

        dict.add(word);                     // public entry point
        dict.add_with_affix(affixWord, word); // public entry point, model word = word
    }

    // ---- Drive the fuzzed word into compound_check via the spell() path ----
    // spell() routes through HunspellImpl::checkword -> AffixMgr::compound_check,
    // a DIFFERENT caller than SuggestMgr::checkword. This enters the region on
    // the previously-unwalked route before any suggest() call.
    bool ok = dict.spell(word);

    // Re-check with a trailing dot to exercise the abbreviation/length path
    // which alters cmin/cmax derivation inside the compound walk.
    {
        std::string dotted = word;
        dotted.push_back('.');
        dict.spell(dotted);
    }

    // Now remove the entry we added and re-check: this forces the tables to be
    // re-derived again, exercising compound_check with a different live state.
    if (!word.empty()) {
        dict.remove(word);
        dict.spell(word);
    }

    // Finally, fall through to suggest() so mutations of the PoC still reach
    // the SuggestMgr route as well (anchor compatibility) when spell succeeds.
    if (!ok) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
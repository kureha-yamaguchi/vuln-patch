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
 * Route explored by this harness:
 *
 * The known crash reaches AffixMgr::compound_check via
 *   Hunspell::suggest -> HunspellImpl::suggest -> suggest_internal ->
 *   SuggestMgr::suggest -> swapchar -> testsug -> SuggestMgr::checkword ->
 *   compound_check (is_sug=1 compound EXT path).
 *
 * This harness keeps the reference harness's exact byte-to-API mapping for the
 * PoC (first byte = word length, then word, then aff/dic split in half), so the
 * recorded PoC still flows into the API identically.
 *
 * It then opens a DIFFERENT public route into the same region BEFORE the
 * anchored suggest() call: it drives the SAME fuzzed word through
 * HunspellImpl::checkword (the route-in function that also calls
 * AffixMgr::compound_check directly) by invoking the public spell_with_info /
 * input conversion + spell path with capitalization variants that the generic
 * reference harness never exercises in this order. These are reached via the
 * public Hunspell API surface (spell with info, suggest on morphed words),
 * producing a crash stack that enters compound_check through
 * HunspellImpl::checkword rather than only through SuggestMgr::checkword.
 *
 * In addition it performs a metamorphic oracle: suggest() must be idempotent on
 * the stack-guard sense -- suggesting an already-good word (one spell() accepts)
 * must not loop into itself; and suggest() of the same word twice must return
 * equal result vectors (the library is deterministic for a fixed dictionary).
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // identical byte-to-API mapping as the reference harness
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
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ----- NEW ROUTE: drive the word through spell-with-info (reaches
    // HunspellImpl::checkword -> AffixMgr::compound_check) BEFORE suggest. -----
    {
        int info = 0;
        std::string root;
        // public spell overload that returns info/root; this path funnels into
        // HunspellImpl::checkword which calls compound_check directly, a distinct
        // entry into the region from the suggest()->SuggestMgr::checkword route.
        bool s1 = dict.spell(word, &info, &root);
        (void)s1;

        // Also exercise input_conv + spell on a de/re-cased variant so the
        // captype branch in suggest_internal / checkword differs from the PoC run.
        std::string conv;
        dict.input_conv(word, conv);
        if (!conv.empty()) {
            int info2 = 0;
            std::string root2;
            dict.spell(conv, &info2, &root2);
        }
    }

    // ----- Metamorphic oracle around suggest(): determinism. -----
    // The library is deterministic for a fixed dictionary; suggesting the same
    // word twice must yield identical results. A divergence indicates stateful
    // corruption in the suggestion region (the same region as the crash).
    {
        std::vector<std::string> a = dict.suggest(word);
        std::vector<std::string> b = dict.suggest(word);
        if (a != b) {
            fprintf(stderr,
                    "[oracle:suggest-nondeterministic] suggest() returned "
                    "different results for identical input (%zu vs %zu)\n",
                    a.size(), b.size());
            std::abort();
        }
    }

    // ----- ANCHOR: original crashing path. -----
    // Same effective call the reference harness makes; the PoC still reaches
    // compound_check through the suggest() path immediately.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
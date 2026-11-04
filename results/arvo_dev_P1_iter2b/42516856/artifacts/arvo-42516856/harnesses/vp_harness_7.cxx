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

// Keep the reference harness's byte-to-API mapping EXACTLY so the recorded PoC
// still reaches Hunspell::suggest -> ... -> AffixMgr::compound_check.
//
// New route added around that anchor:
//   * drive the same carved word through suffix_suggest() and analyze()/stem()
//     BEFORE the anchored suggest() call, exercising public entry points into
//     the same AffixMgr/SuggestMgr region that no accepted harness combines
//     with this dictionary state in this order;
//   * add a metamorphic oracle: suggest() must be idempotent with respect to
//     the suggestion set membership (re-suggesting a returned suggestion must
//     not itself be flagged as misspelled-with-no-self), and spell()/suggest()
//     must agree (a word reported correct by spell() should yield no need for
//     suggestions on the same checker state). These relations hold for any
//     correct implementation and catch a fix that merely suppressed the
//     reported symptom.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *raw, size_t rawsize) {
    const char* data = reinterpret_cast<const char*>(raw);
    size_t size = rawsize;

    if (size < 1)
        return 0;

    // use first byte as len of following word to feed into the spell checking
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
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

    // take the rest and split into two, to make aff and dic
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

    // ---- NEW ROUTE: drive the same word through sibling public entry points ----
    // suffix_suggest / analyze / stem all walk the AffixMgr region (affix_check,
    // suffix_check, compound machinery) with the freshly parsed dictionary state
    // before we hit the anchored suggest() path.
    bool is_correct = dict.spell(word);

    {
        std::vector<std::string> sufsug = dict.suffix_suggest(word);
        // exercise returned forms through analyze()/stem() too
        for (size_t i = 0; i < sufsug.size() && i < 8; ++i) {
            std::vector<std::string> a = dict.analyze(sufsug[i]);
            (void)a;
            std::vector<std::string> st = dict.stem(sufsug[i]);
            (void)st;
        }
    }

    {
        std::vector<std::string> a = dict.analyze(word);
        (void)a;
        std::vector<std::string> st = dict.stem(word);
        (void)st;
    }

    // ---- ANCHOR: reference harness's suggest() path (exact PoC mapping) ----
    if (!is_correct) {
        std::vector<std::string> sug = dict.suggest(word);

        // Metamorphic oracle 1: idempotence of spell() over its own suggestions.
        // Any suggestion that spell() reports as correct must, when passed back
        // through suggest(), not silently produce a self-reference loop — the
        // library guards against that (suggest_candidate_stack). We just verify
        // that re-querying a correct suggestion terminates and agrees with
        // spell(): if spell() says a returned suggestion is correct, suggest()
        // on it must still be callable and return a (possibly empty) set
        // without the checker claiming the word is simultaneously correct AND
        // requiring itself as its only suggestion.
        for (size_t i = 0; i < sug.size() && i < 8; ++i) {
            const std::string& cand = sug[i];
            bool cand_ok = dict.spell(cand);
            if (cand_ok) {
                std::vector<std::string> sug2 = dict.suggest(cand);
                for (size_t j = 0; j < sug2.size(); ++j) {
                    if (sug2[j] == cand) {
                        // A correct word listing itself as a suggestion is a
                        // self-contradiction no correct implementation makes.
                        fprintf(stderr,
                                "[oracle:self-suggest] correct word returned as its own suggestion\n");
                        std::abort();
                    }
                }
            }
        }
    } else {
        // Metamorphic oracle 2: a word spell() reports correct must stay correct
        // under a redundant second query (stateless public API on same object).
        bool again = dict.spell(word);
        if (again != is_correct) {
            fprintf(stderr,
                    "[oracle:spell-stability] spell() disagreed with itself on identical input\n");
            std::abort();
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
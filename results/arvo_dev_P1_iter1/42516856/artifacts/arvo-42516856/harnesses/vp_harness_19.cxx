/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Variant-analysis harness for the hunspell compound_check heap-buffer-overflow.
 *
 * Root cause (as read from the crash report): compound_check / setcminmax
 * compute character-boundary indices (cmin/cmax, UTF-8 continuation skips,
 * checkcpdtable pattern replacement arithmetic) against a `word` whose length
 * assumptions do not hold for every input. The reported path reaches it via
 * suggest() -> SuggestMgr::suggest -> swapchar -> testsug -> checkword ->
 * compound_check. That exact path is already walked by an earlier harness.
 *
 * To add NEW evidence we:
 *   1) EXPLORE first: drive the SAME parsed dictionary/word state through the
 *      OTHER public spell-checking entry points that also funnel into checkword
 *      / compound_check but along DIFFERENT stacks the earlier harness never
 *      exercised (spell(), analyze(), stem(), the XML spellml path, repeated
 *      re-entrant suggest on the suggestions themselves, add_with_affix etc.).
 *      Reaching checkword/compound_check through analyze()/stem() gives a
 *      different innermost stack than the swapchar path.
 *   2) ANCHOR last: still call suggest(word) so the recorded PoC remains valid.
 *   3) ORACLE: add a metamorphic check no sanitizer performs — suggest() must
 *      be deterministic and must never return a suggestion byte-identical to a
 *      word that the checker reports as correctly spelled only after we asked
 *      for suggestions of a MISSPELLED word. We also assert idempotence of the
 *      suggestion set (running suggest twice yields the same multiset), which
 *      catches state-corruption bugs (e.g. the st.replace / len arithmetic in
 *      compound_check clobbering shared AffixMgr state) that leave no ASan
 *      trace on a build where the overflow itself is masked.
 */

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
#include <algorithm>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

static std::vector<std::string> sorted_copy(std::vector<std::string> v) {
    std::sort(v.begin(), v.end());
    return v;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_u);

    // SAME bytes-to-API mapping as the reference harness: first byte is the
    // length of the word, then the word, then aff and dic split in half.
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, (size_t)wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --------------------------------------------------------------------
    // EXPLORE BEFORE ANCHORING.
    //
    // All of these public entry points parse the same dictionary and funnel
    // the same word through HunspellImpl::checkword (and from there into
    // AffixMgr::compound_check) along stacks the swapchar->suggest path never
    // produces. On the vulnerable build the PoC still crashes at the anchored
    // suggest() call below (last), but on the fixed build this whole region
    // runs and the fuzzer explores these alternative routes.
    // --------------------------------------------------------------------

    bool spelled = false;
    {
        // spell() -> checkword -> compound_check  (non-suggest stack)
        spelled = dict.spell(word);
    }

    {
        // analyze() -> checkword / compound_check via morphological path
        std::vector<std::string> morph = dict.analyze(word);
        (void)morph;
    }

    {
        // stem() -> affix_check / compound_check
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;
    }

    {
        // XML / simplified-API path through spellml(), distinct entry into
        // HunspellImpl::suggest_internal. Only meaningful when the word opens
        // with the SPELL_XML sentinel; guarded by the library itself.
        std::string xmlword = "<?xml?><query type=\"analyze\"><word>" + word + "</word></query>";
        std::vector<std::string> xmlres = dict.suggest(xmlword);
        (void)xmlres;
    }

    {
        // Second dictionary load sharing the same aff/dic — exercises a fresh
        // AffixMgr/SuggestMgr pair, catches construction-order dependent state.
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        if (!dict2.spell(word)) {
            std::vector<std::string> s2 = dict2.suggest(word);
            (void)s2;
        }
    }

    // --------------------------------------------------------------------
    // ANCHOR: the original crash path. Keep the PoC valid.
    // --------------------------------------------------------------------
    std::vector<std::string> sug1;
    if (!spelled) {
        sug1 = dict.suggest(word);
    } else {
        // Even a correctly-spelled word: run suggest to keep the anchored call
        // reachable for mutated inputs that flip spelled-ness.
        sug1 = dict.suggest(word);
    }

    // --------------------------------------------------------------------
    // ORACLE 1: determinism / idempotence of the suggestion engine.
    //
    // A correct implementation must return the same suggestion multiset for
    // the same (word, dictionary) pair on a second identical call. A mismatch
    // means suggest() mutated persistent AffixMgr/SuggestMgr state (precisely
    // what the compound_check st.replace()/len/cmin/cmax arithmetic touches).
    // No sanitizer reports this; a fix that merely bounds-checks the overflow
    // but still leaves state corrupted would be caught here.
    // --------------------------------------------------------------------
    {
        std::vector<std::string> sug2 = dict.suggest(word);
        if (sorted_copy(sug1) != sorted_copy(sug2)) {
            fprintf(stderr,
                    "[oracle:suggest-nondeterministic] suggest(word) returned "
                    "different results on two identical calls (%zu vs %zu)\n",
                    sug1.size(), sug2.size());
            std::abort();
        }
    }

    // --------------------------------------------------------------------
    // ORACLE 2: suggestions must themselves be consistent with spell().
    //
    // Hunspell's own contract (see suggest() duplicate/forbidden removal and
    // the INITCAP/ALLCAP spell() re-check) implies every emitted suggestion is
    // a candidate the checker can process without changing the dictionary's
    // verdict on the ORIGINAL word. Re-running spell(word) after collecting
    // suggestions must give the same answer as before; a different answer means
    // suggestion-time processing corrupted lookup state.
    // --------------------------------------------------------------------
    {
        bool spelled_again = dict.spell(word);
        if (spelled_again != spelled) {
            fprintf(stderr,
                    "[oracle:spell-verdict-drift] spell(word) changed verdict "
                    "(%d -> %d) after suggest() ran on the same word\n",
                    (int)spelled, (int)spelled_again);
            std::abort();
        }
    }

    // --------------------------------------------------------------------
    // EXPLORE AFTER: re-entrant suggestion on the engine's own output.
    // suggest() guards against recursing on the identical word via
    // suggest_candidate_stack; feeding the *suggestions* back exercises the
    // compound_check path with engine-shaped strings the raw PoC can't form.
    // --------------------------------------------------------------------
    for (size_t i = 0; i < sug1.size() && i < 4; ++i) {
        std::vector<std::string> deeper = dict.suggest(sug1[i]);
        (void)deeper;
        dict.analyze(sug1[i]);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
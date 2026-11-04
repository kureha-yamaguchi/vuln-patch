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

// Interrogate the root cause of the compound_check heap-buffer-overflow:
// compound_check indexes st[i] / word.compare(i, ...) over [cmin, cmax) where
// cmax is derived from a length (len - cpdmin + 1) that can drift away from the
// real buffer size, especially under scpd-driven st.replace() and across the
// many word forms the suggestion/analysis machinery feeds in.
//
// New route: rather than only Hunspell::suggest, drive the SAME parsed
// dictionary through public entry points the accepted set does not combine in
// this region -- suffix_suggest, analyze, generate, and spell/suggest over a
// family of mutated word forms (prefixes, suffixes, trailing dots, reversed) --
// so AffixMgr::compound_check / cpdrep_check / cpdwordpair_check / get_syllable
// / setcminmax / cpdcase_check are exercised over a wide spread of len/cmax
// combinations before the anchored suggest() reproduces the original path.

static void feed_forms(Hunspell& dict, const std::string& base) {
    if (base.empty())
        return;

    // Build a family of related word forms exercising different lengths so the
    // compound_check cmin/cmax indexing meets many boundary conditions.
    std::vector<std::string> forms;
    forms.push_back(base);

    // trailing dot(s) -> exercises the abbv path and + '.' suggestions
    forms.push_back(base + ".");
    forms.push_back(base + "..");

    // reversed (complexprefixes-style stress on indexing)
    std::string rev(base.rbegin(), base.rend());
    forms.push_back(rev);

    // doubled -> long word, pushes cmax into larger territory
    forms.push_back(base + base);

    // progressive prefixes -> many distinct lengths through the same table
    for (size_t cut = 1; cut <= base.size() && cut <= 8; ++cut)
        forms.push_back(base.substr(0, cut));

    for (size_t k = 0; k < forms.size(); ++k) {
        const std::string& w = forms[k];
        if (w.empty())
            continue;

        // ---- metamorphic / stateless oracle ----
        // spell() is a pure query over immutable dictionary state: two
        // consecutive calls on the identical word must agree. A fix that
        // leaves compound_check's buffer logic in an inconsistent state
        // (e.g. mutating shared scratch like 'st' sizing) could make this
        // disagree without an ASan trip.
        bool s1 = dict.spell(w);
        bool s2 = dict.spell(w);
        if (s1 != s2) {
            fprintf(stderr,
                    "[oracle:spell-nondeterminism] spell() disagreed on repeated "
                    "identical query\n");
            std::abort();
        }

        // Route into the compound-check region via analysis / generation /
        // affix-suggestion entry points (uncovered combination for this set).
        std::vector<std::string> a = dict.analyze(w);
        (void)a;
        std::vector<std::string> st = dict.stem(w);
        (void)st;

        // suffix_suggest drives affix_check / suffix_check which share the
        // same word-length assumptions that compound_check relies on.
        std::vector<std::string> ss = dict.suffix_suggest(w);
        (void)ss;

        // generate pairs the word with others -> different len feeding.
        if (!forms.empty()) {
            std::vector<std::string> g = dict.generate(w, forms[0]);
            (void)g;
        }

        // suggest on the unspelled forms reaches SuggestMgr::suggest ->
        // swapchar/replchars/... -> testsug -> checkword -> compound_check.
        if (!s1) {
            std::vector<std::string> sg = dict.suggest(w);
            (void)sg;
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's bytes->API mapping so the recorded PoC
    // remains a valid seed: first byte = word length, then word, then the
    // remainder split into .aff and .dic.
    const char* p = reinterpret_cast<const char*>(data);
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
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Mild input-conversion exercise (public entry) before the heavy routes.
    {
        std::string conv = dict.input_conv(word);
        if (!conv.empty())
            feed_forms(dict, conv);
    }

    // New route: drive the parsed dictionary through analyze/stem/
    // suffix_suggest/generate/spell over a family of word forms, exercising
    // the compound_check indexing over many len/cmax combinations.
    feed_forms(dict, word);

    // Anchor last: the original PoC path. On the vulnerable build the forms
    // above already explore the region; on the fixed build this still runs and
    // the fuzzer continues from the new route.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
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

// H9-alternative route: XMLParser header is unavailable in this project's
// include path, so instead we open a NEW route into the compound_check region
// via the SPELL_XML simplified-API path (HunspellImpl::spellml) and via the
// analyze/stem morphological entry points, plus a determinism oracle that no
// sanitizer performs. The PoC's byte-to-API mapping is preserved exactly so the
// recorded seed still drives the anchored suggest() call.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // --- identical byte-to-API mapping as the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---------------------------------------------------------------
    // NEW ROUTE 1: morphological entry points (analyze / stem).
    // These dispatch through compound_check_morph / lookup and reach the
    // same setcminmax + word-index assumptions along a path the suggest()
    // seed does not take first.  Done BEFORE the anchored call so that on
    // the fixed build this whole route is exercised.
    // ---------------------------------------------------------------
    {
        std::vector<std::string> an = dict.analyze(word);
        std::vector<std::string> st = dict.stem(word);
        // feed the stems back through analyze to drive re-entrant indexing
        for (size_t i = 0; i < st.size() && i < 4; ++i) {
            dict.analyze(st[i]);
        }
        // metamorphic oracle: analyze() must be deterministic for identical
        // input and identical dictionary state.  A fix that smuggles stale
        // index state between calls would show up as a differing result set.
        std::vector<std::string> an2 = dict.analyze(word);
        if (an.size() != an2.size()) {
            fprintf(stderr,
                    "[oracle:analyze-nondeterminism] %zu vs %zu results\n",
                    an.size(), an2.size());
            std::abort();
        }
        for (size_t i = 0; i < an.size(); ++i) {
            if (an[i] != an2[i]) {
                fprintf(stderr,
                        "[oracle:analyze-nondeterminism] result %zu differs\n", i);
                std::abort();
            }
        }
    }

    // ---------------------------------------------------------------
    // NEW ROUTE 2: SPELL_XML simplified-API path.
    // Wrapping the word in a <?xml ... ?> / <query>/<word> envelope makes
    // suggest_internal take the spellml() branch, which RE-EXTRACTS the word
    // from the XML text with a different string construction (possibly
    // carrying trailing UTF-8 fragments) before dispatching back into the
    // compound_check region.  This is a route no accepted harness walks.
    // ---------------------------------------------------------------
    {
        // SPELL_XML magic prefix recognised by suggest_internal: "<?xml?>"
        std::string xml;
        xml.reserve(word.size() + 64);
        xml += "<?xml?>";
        xml += "<query type=\"analyze\"><word>";
        xml += word;
        xml += "</word></query>";
        // spell() routes XML queries through spellml -> suggest/analyze.
        dict.spell(xml);
        dict.suggest(xml);

        std::string xml2;
        xml2 += "<?xml?>";
        xml2 += "<query type=\"generate\"><word>";
        xml2 += word;
        xml2 += "</word><word>";
        xml2 += word;
        xml2 += "</word></query>";
        dict.suggest(xml2);
    }

    // ---------------------------------------------------------------
    // ANCHOR: the exact reference-harness call sequence on the raw word,
    // so the recorded PoC still drives the known compound_check path and the
    // seed remains valid for this harness's mutations.
    // ---------------------------------------------------------------
    if (!dict.spell(word)) {
        std::vector<std::string> s1 = dict.suggest(word);
        // determinism oracle on suggest(): identical input + state must
        // yield an identical suggestion list.  Catches a fix that merely
        // masked the overflow symptom behind a stateful shortcut.
        std::vector<std::string> s2 = dict.suggest(word);
        if (s1.size() != s2.size()) {
            fprintf(stderr,
                    "[oracle:suggest-nondeterminism] %zu vs %zu results\n",
                    s1.size(), s2.size());
            std::abort();
        }
        for (size_t i = 0; i < s1.size(); ++i) {
            if (s1[i] != s2[i]) {
                fprintf(stderr,
                        "[oracle:suggest-nondeterminism] result %zu differs\n", i);
                std::abort();
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
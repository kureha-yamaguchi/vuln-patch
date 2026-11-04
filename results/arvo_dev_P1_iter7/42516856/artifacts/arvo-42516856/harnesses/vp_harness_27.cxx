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

// H8 variant, reworked: the parsers library is not linked into this target, so
// TextParser is unavailable.  Instead we exercise the SAME stale-index /
// token-rewrite assumption that TextParser::change_token makes, but through the
// public Hunspell API only: we obtain real suggestions for a token, then splice
// each suggestion back into the surrounding line exactly as change_token would,
// re-tokenise, and re-query.  This drives new public entry points (analyze,
// stem, the SPELLML path) into the compound_check region along routes the
// suggest-only harnesses do not take, and adds a metamorphic oracle on the
// splice/re-tokenise round trip.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

    // Same bytes-to-API mapping as the reference harness so the recorded PoC
    // remains a valid seed: first byte is the word length.
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Remainder split into aff and dic halves, same as the reference harness.
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }
    {
        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- Anchor: reproduce the PoC's path first. ----
    // On the vulnerable build this reaches AffixMgr::compound_check via suggest.
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);

        // ---- New route: emulate change_token's splice-back behaviour. ----
        // change_token takes head/token offsets captured BEFORE the rewrite and
        // reuses them AFTER growing the line with a replacement word.  We do the
        // analogous thing at API level: build a "line" = prefix + word + suffix,
        // record the token offset, then for each suggestion resize/append/append
        // exactly like change_token, and re-drive the library on the rewritten
        // token.  Lengths differ from the original word, so compound_check sees
        // candidates whose size is driven by the replacement, not the input.
        const std::string prefix = "ab ";
        const std::string suffix = " cd";
        std::string line = prefix + word + suffix;
        size_t token = prefix.size();            // start of token in line
        size_t head = prefix.size() + word.size();  // end of token in line

        for (size_t k = 0; k < sug.size() && k < 8; ++k) {
            const std::string& rep = sug[k];

            // Mirror TextParser::change_token's arithmetic exactly.
            std::string remainder = line.substr(head);
            std::string rewritten = line;
            rewritten.resize(token);
            rewritten.append(rep);
            rewritten.append(remainder);

            // The new token span after the rewrite.
            size_t new_token = token;
            size_t new_head = token + rep.size();

            // Metamorphic oracle: any correct splice must preserve prefix and
            // suffix and place the replacement exactly where the token was.
            if (rewritten.compare(0, token, line, 0, token) != 0) {
                fprintf(stderr, "[oracle:splice-prefix] prefix corrupted by token rewrite\n");
                std::abort();
            }
            if (new_head <= rewritten.size() &&
                rewritten.compare(new_head, remainder.size(), remainder) != 0) {
                fprintf(stderr, "[oracle:splice-suffix] suffix corrupted by token rewrite\n");
                std::abort();
            }
            if (rewritten.substr(new_token, rep.size()) != rep) {
                fprintf(stderr, "[oracle:splice-token] token not placed at recorded offset\n");
                std::abort();
            }

            // Re-drive the library on the rewritten token: this feeds a fresh
            // candidate whose length is set by the replacement into the same
            // compound_check region via spell/suggest and the morph twin.
            if (!rep.empty()) {
                if (!dict.spell(rep))
                    dict.suggest(rep);
                dict.analyze(rep);
                dict.stem(rep);
            }
        }
    }

    // ---- Additional routes into the region not taken by suggest-only harnesses. ----
    // Morphological twin compound_check_morph and the SPELLML dispatcher reach
    // the same setcminmax / neighbour-indexing code through different string
    // construction.
    dict.analyze(word);
    dict.stem(word);

    {
        // SPELLML query: HunspellImpl::spellml re-extracts the word from <word>
        // and dispatches to suggest/analyze with a differently-constructed string.
        std::string xml =
            "<?xml?><query type=\"analyze\"><word>" + word + "</word></query>";
        dict.suggest(xml);
    }
    {
        std::string xml =
            "<?xml?><query type=\"generate\"><word>" + word + "</word></query>";
        dict.suggest(xml);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
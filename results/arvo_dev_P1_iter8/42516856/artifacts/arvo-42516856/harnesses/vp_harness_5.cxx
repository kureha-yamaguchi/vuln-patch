#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>
#include <hunspell/hunspell.hxx>

// H4: SuggestMgr::replchars route into AffixMgr::compound_check
//
// Anchor: keep the reference harness byte-to-API mapping EXACTLY so the
// recorded PoC still reaches Hunspell::suggest with the same word/aff/dic.
//   first byte  = word length
//   then        = word bytes
//   remainder   = split in half into .aff and .dic
//
// Explore: we ALWAYS call suggest(word) (the reference gates it behind
// !spell()). This forces the suggestion engine (replchars, swapchar, ...)
// to run on more inputs, driving the replchars -> testsug -> checkword ->
// compound_check path that H4 targets.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *raw, size_t rawsize) {
    if (rawsize < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(raw);
    size_t size = rawsize;

    // --- EXACT reference mapping ---
    int wordlen = data[0];            // signed char promotion, same as reference
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    // Write the primary (fuzzer-owned) aff/dic exactly as the reference does.
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    // -------- Anchor path: reference dictionary, reference call order,
    //          but suggest() is always invoked to keep the engine running. --------
    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        // Reference: if (!spell) suggest.  We run both to widen coverage,
        // while still feeding the PoC word to suggest() the same way.
        bool ok = dict.spell(word);
        if (!ok)
            dict.suggest(word);
        else
            dict.suggest(word);   // drive suggest even when spell() passed
    } catch (...) {
        return 0;
    }

    // -------- Exploration path: H4 scaffold --------
    // Build an aff file that specifically enables REP entries together with
    // COMPOUNDFLAG / CHECKCOMPOUNDPATTERN and a small CPDMIN, so that the
    // replchars mutator produces candidates whose lengths diverge from the
    // input word and hit the checkcompoundpattern cmax adjustment in
    // compound_check.  The fuzzed word (and part of the fuzzed payload used
    // as REP replacement text) controls the candidate lengths.
    {
        // Carve a couple of REP replacement fragments from the fuzz payload
        // so libFuzzer can vary them; keep them short so they drive length
        // divergence rather than noise.
        std::string frag_from, frag_to;
        {
            size_t avail = dicsize;
            const char* p = data + affsize;
            // first fragment: up to 3 bytes
            size_t n1 = avail < 3 ? avail : 3;
            for (size_t k = 0; k < n1; ++k) {
                char c = p[k];
                frag_from.push_back((c >= 0x21 && c < 0x7f) ? c : 'a');
            }
            size_t n2 = (avail > n1) ? (avail - n1 < 3 ? avail - n1 : 3) : 0;
            for (size_t k = 0; k < n2; ++k) {
                char c = p[n1 + k];
                frag_to.push_back((c >= 0x21 && c < 0x7f) ? c : 'b');
            }
        }
        if (frag_from.empty()) frag_from = "a";
        if (frag_to.empty())   frag_to   = "bb";   // length divergence

        std::ostringstream aff2;
        aff2 << "SET UTF-8\n";
        aff2 << "TRY abcdefghijklmnopqrstuvwxyz\n";
        aff2 << "COMPOUNDMIN 1\n";
        aff2 << "COMPOUNDFLAG A\n";
        aff2 << "ONLYMAXDIFF\n";
        aff2 << "MAXCPDSUGS 100\n";
        // REP table
        aff2 << "REP 3\n";
        aff2 << "REP " << frag_from << " " << frag_to << "\n";
        aff2 << "REP a xx\n";
        aff2 << "REP ab c\n";
        // CHECKCOMPOUNDPATTERN entries drive the scpd branch in compound_check
        aff2 << "CHECKCOMPOUNDPATTERN 3\n";
        aff2 << "CHECKCOMPOUNDPATTERN a b\n";
        aff2 << "CHECKCOMPOUNDPATTERN xy z\n";
        aff2 << "CHECKCOMPOUNDPATTERN " << frag_from << " " << frag_to << "\n";

        std::ostringstream dic2;
        dic2 << "6\n";
        dic2 << "a/A\n";
        dic2 << "b/A\n";
        dic2 << "ab/A\n";
        dic2 << "xy/A\n";
        dic2 << "foo/A\n";
        dic2 << "bar/A\n";

        {
            std::ofstream aff("/tmp/test2.aff",
                              std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
            std::string s = aff2.str();
            aff.write(s.data(), s.size());
            aff.close();

            std::ofstream dic("/tmp/test2.dic",
                              std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
            std::string d = dic2.str();
            dic.write(d.data(), d.size());
            dic.close();
        }

        try {
            Hunspell dict2("/tmp/test2.aff", "/tmp/test2.dic");
            // Feed the SAME fuzzed word; since it is unlikely to be in the
            // dictionary, suggest() runs the full mutator chain (capchars,
            // replchars, swapchar, longswapchar, extrachar, forgotchar, ...)
            // each calling testsug -> checkword(cpdsuggest=1) ->
            // compound_check with REP-divergent candidate lengths.
            if (!dict2.spell(word))
                dict2.suggest(word);

            // Also drive a few short/degenerate variants of the word so that
            // the checkcompoundpattern cmax = len - cpdmin + 1 adjustment is
            // more likely to push the compound_check index past the buffer.
            if (!word.empty()) {
                std::string w1 = word.substr(0, word.size() > 2 ? 2 : word.size());
                if (!dict2.spell(w1))
                    dict2.suggest(w1);

                std::string w2 = word + frag_to;  // longer candidate seed
                if (!dict2.spell(w2))
                    dict2.suggest(w2);
            }
        } catch (...) {
            return 0;
        }
    }

    return 0;
}
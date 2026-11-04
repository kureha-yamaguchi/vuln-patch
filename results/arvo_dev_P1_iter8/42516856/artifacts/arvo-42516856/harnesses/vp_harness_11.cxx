/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Keep the reference harness's byte-to-API mapping exactly for the PoC path,
// but ALSO drive the same fuzzed word through a second dictionary whose .aff
// carries COMPOUNDFLAG / COMPOUNDBEGIN / COMPOUNDPERMITFLAG / CHECKCOMPOUNDPATTERN
// and a tiny CPDMIN so the compound suggestion cycle (cpdsuggest==1) runs and
// SuggestMgr::twowords -> checkword -> AffixMgr::compound_check is exercised.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *in, size_t insize) {
    if (insize < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(in);
    size_t size = insize;

    // --- EXACT reference mapping for the anchored PoC path ---
    int wordlen = static_cast<signed char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    const char* rest = data + wordlen;
    size_t restsize = size - wordlen;

    // split remainder into aff and dic (same as reference)
    size_t affsize = restsize / 2;
    size_t dicsize = restsize - affsize;

    // ---- Path A: the reference route, unchanged mapping (keeps PoC valid) ----
    {
        std::ofstream aff("/tmp/test_a.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(rest, affsize);
        aff.close();

        std::ofstream dic("/tmp/test_a.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(rest + affsize, dicsize);
        dic.close();

        try {
            Hunspell dict("/tmp/test_a.aff", "/tmp/test_a.dic");
            if (!dict.spell(word))
                dict.suggest(word);
        } catch (...) {
            // library may throw on malformed dictionaries; ignore like the ref harness context
        }
    }

    // ---- Path B: NEW ROUTE -- scaffolded compound dictionary ----
    // Build an .aff that forces the compound cycle (cpdsuggest==1) so that
    // SuggestMgr::twowords and the CHECKCOMPOUNDPATTERN branch in
    // AffixMgr::compound_check are reached along a path the PoC's plain run
    // does not exercise. Fuzz bytes are spliced into the pattern/word fields so
    // candidate lengths (controlling cmax = len - cpdmin + 1) stay attacker
    // controlled.
    {
        // Carve a couple of short pattern fragments from the fuzz tail so the
        // CHECKCOMPOUNDPATTERN len adjustment varies with input, but keep them
        // small to stay fast.
        std::string p1, p2, p3;
        {
            const char* tail = rest + affsize;
            size_t avail = dicsize;
            size_t take = avail < 6 ? avail : 6;
            // sanitize into a byte that is legal-ish in aff pattern fields
            for (size_t i = 0; i < take; ++i) {
                char c = tail[i];
                if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '\0')
                    c = 'a';
                if (i < 2) p1.push_back(c);
                else if (i < 4) p2.push_back(c);
                else p3.push_back(c);
            }
        }
        if (p1.empty()) p1 = "a";
        if (p2.empty()) p2 = "b";
        if (p3.empty()) p3 = "c";

        std::ostringstream aff;
        aff << "SET UTF-8\n";
        aff << "TRY abcdefghijklmnopqrstuvwxyz\n";
        aff << "COMPOUNDFLAG A\n";
        aff << "COMPOUNDBEGIN B\n";
        aff << "COMPOUNDMIDDLE M\n";
        aff << "COMPOUNDEND E\n";
        aff << "COMPOUNDPERMITFLAG P\n";
        aff << "COMPOUNDMIN 1\n";
        // CHECKCOMPOUNDPATTERN entries drive the branch that advances i past
        // the buffer (cmax = len - cpdmin + 1); feed fuzz-derived patterns.
        aff << "CHECKCOMPOUNDPATTERN 2\n";
        aff << "CHECKCOMPOUNDPATTERN " << p1 << " " << p2 << "\n";
        aff << "CHECKCOMPOUNDPATTERN " << p3 << " " << p1 << "\n";
        aff << "MAXCPDSUGS 100\n";

        std::ofstream afff("/tmp/test_b.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string affstr = aff.str();
        afff.write(affstr.data(), affstr.size());
        afff.close();

        // dictionary with a few short compound-flagged stems so the compound
        // cycle has material to work with
        std::ostringstream dic;
        dic << "6\n";
        dic << "a/ABPME\n";
        dic << "b/ABPME\n";
        dic << "c/ABPME\n";
        dic << "ab/ABPME\n";
        dic << "bc/ABPME\n";
        // also include a stem derived from the fuzzed word so candidate
        // lengths can match / diverge
        {
            std::string dw;
            for (size_t i = 0; i < word.size() && i < 8; ++i) {
                char c = word[i];
                if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '/' || c == '\0')
                    c = 'd';
                dw.push_back(c);
            }
            if (dw.empty()) dw = "d";
            dic << dw << "/ABPME\n";
        }

        std::ofstream dicf("/tmp/test_b.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string dicstr = dic.str();
        dicf.write(dicstr.data(), dicstr.size());
        dicf.close();

        try {
            Hunspell dict("/tmp/test_b.aff", "/tmp/test_b.dic");
            // Drive the SAME fuzzed word through the compound suggestion cycle.
            // suggest() routes: HunspellImpl::suggest -> suggest_internal ->
            // SuggestMgr::suggest (cpdsuggest loop) -> twowords/swapchar/... ->
            // checkword -> AffixMgr::compound_check.
            if (!dict.spell(word))
                dict.suggest(word);

            // Re-drive with a short/degenerate variant to push candidate
            // lengths near the cpdmin boundary (the exact condition that makes
            // cmax = len - cpdmin + 1 advance i out of bounds).
            if (word.size() >= 2) {
                std::string shortw = word.substr(0, word.size() - 1);
                if (!dict.spell(shortw))
                    dict.suggest(shortw);
            }
            if (!word.empty()) {
                std::string tiny = word.substr(0, 1);
                dict.suggest(tiny);
            }
        } catch (...) {
            return 0;
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
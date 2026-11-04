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

// H4: reach SuggestMgr::twowords / replchars / mapchars -> checkword ->
// AffixMgr::compound_check with substrings/REP/MAP-rewritten candidates.
//
// Anchor: keep the reference harness byte-to-API mapping EXACTLY so the
// recorded PoC still drives Hunspell::suggest the same way.
//
// Explore: build a SECOND, augmented .aff that splices the fuzz-owned aff
// bytes together with REP / MAP tables plus COMPOUNDFLAG, and run the same
// word through a second Hunspell instance. This feeds candidate strings whose
// length is determined by the REP/MAP replacement entries (not the input
// word) into the same compound_check cmax-vs-size assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // --- reference byte-to-API mapping (keep EXACT for PoC anchoring) ---
    int wordlen = data[0];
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
    const char* affptr = data;
    size_t dicsize = size - affsize;
    const char* dicptr = data + affsize;

    // Write the plain aff/dic exactly as the reference harness does.
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(affptr, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(dicptr, dicsize);
        dic.close();
    }

    // ---- ANCHOR: reproduce the reference harness call path first ----
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    }

    // ---- EXPLORE (H4): REP / MAP + COMPOUNDFLAG augmented dialect ----
    // Build an aff that prepends REP and MAP tables plus compounding so the
    // suggest pass runs replchars/mapchars/twowords, which call checkword on
    // substituted substrings -> compound_check.
    {
        // Carve a few REP/MAP entry bytes from the fuzz-owned aff region so
        // the fuzzer controls the replacement lengths (what drives cmax).
        std::string augaff;
        augaff += "SET UTF-8\n";
        augaff += "TRY abcdefghijklmnopqrstuvwxyz\n";
        augaff += "COMPOUNDFLAG A\n";
        augaff += "COMPOUNDMIN 1\n";
        augaff += "CHECKCOMPOUNDREP\n";
        augaff += "CHECKCOMPOUNDTRIPLE\n";
        augaff += "SIMPLIFIEDTRIPLE\n";

        // Derive replacement fragments from fuzz bytes (length-varying).
        auto frag = [&](size_t off, size_t maxlen) -> std::string {
            std::string s;
            for (size_t k = 0; k < maxlen && (off + k) < affsize; ++k) {
                unsigned char c = (unsigned char)affptr[off + k];
                // keep to printable-ish chars that survive aff parsing lines
                if (c == '\n' || c == '\r' || c == ' ' || c == 0)
                    break;
                s.push_back((char)c);
            }
            if (s.empty())
                s = "x";
            return s;
        };

        std::string r1 = frag(0, 6);
        std::string r2 = frag(6, 6);
        std::string r3 = frag(12, 6);
        std::string r4 = frag(18, 6);

        augaff += "REP 2\n";
        augaff += "REP " + r1 + " " + r2 + "\n";
        augaff += "REP " + r3 + " " + r4 + "\n";

        augaff += "MAP 2\n";
        augaff += "MAP " + r1 + r2 + "\n";
        augaff += "MAP " + r3 + r4 + "\n";

        augaff += "CHECKCOMPOUNDPATTERN 1\n";
        augaff += "CHECKCOMPOUNDPATTERN " + r1 + " " + r2 + "\n";

        // Append any remaining fuzz-owned aff bytes verbatim so the fuzzer can
        // still reach other aff options from here.
        augaff.append(affptr, affsize);

        // Dictionary: give stems that carry the compound flag so the first-word
        // lookup in compound_check succeeds and execution goes deeper. Also
        // splice fuzz-owned dic bytes so the fuzzer owns the stem set.
        std::string augdic;
        augdic += "4\n";
        augdic += "a/A\n";
        augdic += "ab/A\n";
        augdic += (r1.empty() ? std::string("x") : r1) + "/A\n";
        augdic += (r2.empty() ? std::string("y") : r2) + "/A\n";
        augdic.append(dicptr, dicsize);

        {
            std::ofstream aff("/tmp/test2.aff",
                              std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
            aff.write(augaff.data(), augaff.size());
            aff.close();

            std::ofstream dic("/tmp/test2.dic",
                              std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
            dic.write(augdic.data(), augdic.size());
            dic.close();
        }

        Hunspell dict2("/tmp/test2.aff", "/tmp/test2.dic");

        // Drive the same word (the PoC's own word bytes) through suggest, now
        // via the REP/MAP/compound dialect so replchars/mapchars/twowords feed
        // substituted candidates into compound_check.
        if (!dict2.spell(word))
            dict2.suggest(word);

        // Also probe the stem-derived candidates directly through suggest so
        // the substring/replacement candidate lengths vary independently of the
        // input word length.
        if (!r1.empty()) {
            std::string probe = r1 + r2;
            if (!dict2.spell(probe))
                dict2.suggest(probe);
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
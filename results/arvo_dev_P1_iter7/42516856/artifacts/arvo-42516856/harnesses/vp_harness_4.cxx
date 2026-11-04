/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* H4 variant harness: drive compound_check via REP/MAP-table suggestion paths
 * (replchars/mapchars -> testsug -> checkword(cpdsuggest=1) -> compound_check).
 *
 * This differs from the recorded-PoC route (swapchar) by building a .aff that
 * carries REP and MAP tables plus COMPOUNDFLAG, so the candidates reaching
 * compound_check are REP-replaced / MAP-replaced substrings whose length is
 * controlled by the .aff tables rather than by the input word. The same
 * cmax-vs-word.size() assumption in compound_check is exercised along a path a
 * SuggestMgr-candidate-shape fix would miss.
 *
 * Anchor: keep the reference harness's bytes->API mapping for the main input
 * (first byte = word length, word bytes verbatim, then the rest splits into
 * aff/dic). We splice fuzz-owned bytes into the REP/MAP/COMPOUND fields so the
 * fuzzer starts inside the right dialect, and ALSO drive the public spell()/
 * suggest() entry points so, on a fixed build, exploration continues past the
 * anchor.
 */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Emit a short printable token from fuzz bytes (letters only), length 1..maxlen.
static std::string carve_token(const uint8_t*& p, size_t& remain, size_t maxlen) {
    std::string s;
    size_t want = 1 + (remain ? (p[0] % maxlen) : 0);
    if (remain) { ++p; --remain; }
    for (size_t i = 0; i < want && remain; ++i) {
        // Map into [a-z] to make valid-ish stems/patterns; keep some high bytes
        // for UTF-8-ish continuation exploration.
        uint8_t b = *p++;
        --remain;
        if (b & 0x80) {
            s.push_back(static_cast<char>(b)); // allow raw high bytes too
        } else {
            s.push_back(static_cast<char>('a' + (b % 26)));
        }
    }
    if (s.empty()) s.push_back('a');
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    // --- Anchor mapping (same as reference harness) ---------------------------
    int wordlen = data[0];
    const uint8_t* cur = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(cur), static_cast<size_t>(wordlen));
    cur += wordlen;
    rem -= wordlen;

    // --- Build an .aff in the REP/MAP + COMPOUND dialect (H4) ------------------
    // We construct fuzz-owned REP and MAP entries, plus a COMPOUNDFLAG, so that
    // SuggestMgr::replchars / mapchars generate candidates whose lengths are
    // dictated by these tables, then feed them to compound_check via cpdsuggest.
    std::ostringstream aff;

    const uint8_t* ap = cur;
    size_t arem = rem;

    // Optionally select UTF-8 mode from a fuzz bit so we can reach both the
    // 8-bit and UTF-8 setcminmax branches across inputs.
    bool utf8mode = false;
    if (arem) { utf8mode = (ap[0] & 1); ++ap; --arem; }
    if (utf8mode)
        aff << "SET UTF-8\n";
    else
        aff << "SET ISO8859-1\n";

    // Compound configuration. COMPOUNDMIN carved from fuzz bytes (give the
    // fuzzer the whole small range including odd / tiny values that push cmax
    // toward word.size()).
    int cpdmin = 1;
    if (arem) { cpdmin = 1 + (ap[0] % 6); ++ap; --arem; } // 1..6
    aff << "COMPOUNDMIN " << cpdmin << "\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "COMPOUNDBEGIN B\n";
    aff << "COMPOUNDEND C\n";

    // A couple of compound-time checks that index word[i-1]/word[i+1].
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "CHECKCOMPOUNDCASE\n";
    aff << "CHECKCOMPOUNDREP\n";
    aff << "SIMPLIFIEDTRIPLE\n";

    // REP table: fuzz-owned entries. REP replacements feed replchars candidates.
    {
        int nrep = 1;
        if (arem) { nrep = 1 + (ap[0] % 4); ++ap; --arem; } // 1..4
        aff << "REP " << nrep << "\n";
        for (int i = 0; i < nrep; ++i) {
            std::string from = carve_token(ap, arem, 4);
            std::string to = carve_token(ap, arem, 6); // 'to' can be longer
            aff << "REP " << from << " " << to << "\n";
        }
    }

    // MAP table: fuzz-owned entries. MAP replacements feed mapchars candidates.
    {
        int nmap = 1;
        if (arem) { nmap = 1 + (ap[0] % 3); ++ap; --arem; } // 1..3
        aff << "MAP " << nmap << "\n";
        for (int i = 0; i < nmap; ++i) {
            std::string m = carve_token(ap, arem, 5);
            if (m.size() < 2) m += "b";
            aff << "MAP " << m << "\n";
        }
    }

    // A CHECKCOMPOUNDPATTERN with a replacement, to also exercise the scpd
    // branch's len/cmax recompute against the original word.
    {
        std::string p1 = carve_token(ap, arem, 3);
        std::string p2 = carve_token(ap, arem, 3);
        std::string p3 = carve_token(ap, arem, 4); // pattern3 (matched in word)
        aff << "CHECKCOMPOUNDPATTERN 1\n";
        aff << "CHECKCOMPOUNDPATTERN " << p3 << " " << p1 << " " << p2 << "\n";
    }

    // --- Build the .dic ------------------------------------------------------
    // Provide a few stems carrying the compound flags so first-word lookup
    // succeeds and execution descends into compound_check. Mix in fuzz tokens.
    std::ostringstream dic;
    {
        // collect up to a handful of stems
        std::string s1 = carve_token(ap, arem, 6);
        std::string s2 = carve_token(ap, arem, 6);
        std::string s3 = carve_token(ap, arem, 6);
        // Also derive stems from the word itself so lookups can hit.
        std::string ww = word.empty() ? std::string("ab") : word;

        aff << "\n"; // ensure aff terminates cleanly

        dic << "6\n";
        dic << s1 << "/A\n";
        dic << s2 << "/AB\n";
        dic << s3 << "/AC\n";
        dic << ww << "/A\n";
        if (ww.size() > 1)
            dic << ww.substr(0, ww.size() / 2) << "/AB\n";
        else
            dic << "zz/AB\n";
        dic << "x/ABC\n";
    }

    std::string affstr = aff.str();
    std::string dicstr = dic.str();

    // --- Write to temp files and run the real API ----------------------------
    {
        std::ofstream af("/tmp/h4.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        af.write(affstr.data(), static_cast<std::streamsize>(affstr.size()));
        af.close();
        std::ofstream df("/tmp/h4.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        df.write(dicstr.data(), static_cast<std::streamsize>(dicstr.size()));
        df.close();
    }

    Hunspell dict("/tmp/h4.aff", "/tmp/h4.dic");

    // Drive the REP/MAP-table suggestion route: force suggest() even when the
    // word is "spelled" so replchars/mapchars run and feed compound_check.
    bool ok = dict.spell(word);
    if (!ok) {
        std::vector<std::string> sugg = dict.suggest(word);
        (void)sugg;
    } else {
        // Even when spell() succeeds, probe suggest() on a lightly mutated word
        // so the REP/MAP candidate generators still fire along this route.
        std::string w2 = word;
        if (!w2.empty()) w2[0] = static_cast<char>(w2[0] ^ 0x20);
        std::vector<std::string> sugg = dict.suggest(w2);
        (void)sugg;
    }

    return 0;
}
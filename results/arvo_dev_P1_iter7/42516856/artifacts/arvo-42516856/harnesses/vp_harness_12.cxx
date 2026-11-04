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
 * H4: SuggestMgr::twowords / replchars / mapchars -> checkword on split
 * substrings -> AffixMgr::compound_check.
 *
 * Route taken that no accepted harness has walked:
 *   - We build the .aff container OURSELVES so the library starts inside the
 *     REP / MAP + COMPOUND dialect (not discovered from the PoC bytes), then
 *     splice the fuzz bytes into the REP/MAP entry fields and the word.
 *   - New public entry points exercised: Hunspell::analyze() and
 *     Hunspell::stem() (morphological twin path, compound_check_morph), plus
 *     Hunspell::suggest() to anchor the known site.
 *
 * The REP/MAP entries make checkword receive substrings whose length is set by
 * the .aff tables rather than the input word, so compound_check sees a word
 * whose size the cmax computation did not account for (same root-cause
 * assumption: split index i still valid for word.size()).
 *
 * Byte-to-API mapping is kept IDENTICAL to the reference harness for the word
 * and the dic/aff split, so the recorded PoC remains a valid seed; we only
 * splice a scaffold header in front of the fuzz-owned aff body.  The word
 * length is read as an UNSIGNED byte to avoid the harness's own length_error.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // use first byte as len of following word (UNSIGNED to avoid negative len)
    size_t wordlen = static_cast<size_t>(data[0]);
    const uint8_t *p = data + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        return 0;

    std::string word(reinterpret_cast<const char *>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // split the remainder into aff-body and dic, exactly like the reference
    size_t affsize = rem / 2;
    std::string affbody(reinterpret_cast<const char *>(p), affsize);
    std::string dicbody(reinterpret_cast<const char *>(p + affsize), rem - affsize);

    // Build the .aff container ourselves: force the REP / MAP + COMPOUND dialect
    // so the library starts inside the branch this harness wants to probe.
    // Splice fuzz bytes into the REP/MAP entry fields.
    //
    // Carve a few control bytes from the word (if present) to shape the
    // REP/MAP entries; otherwise fall back to fixed small entries.  Entries are
    // deliberately short / possibly degenerate so the substrings fed into
    // checkword can violate the cmax assumption.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "TRY abcABC\n";
    aff += "COMPOUNDMIN 1\n";
    aff += "COMPOUNDFLAG A\n";
    aff += "ONLYMAXDIFF 0\n";
    aff += "MAXCPDSUGS 1000\n";
    aff += "CHECKCOMPOUNDREP\n";
    aff += "SIMPLIFIEDTRIPLE\n";
    aff += "CHECKCOMPOUNDTRIPLE\n";

    // Derive REP table entries from the first word bytes so the fuzzer can
    // steer them, with a fixed-size fallback.
    auto bchar = [&](size_t idx, char dflt) -> char {
        if (idx < word.size()) {
            unsigned char c = static_cast<unsigned char>(word[idx]);
            // keep it printable-ish and non-space to stay a valid table token
            if (c <= 0x20 || c == 0x7f) c = static_cast<unsigned char>(dflt);
            return static_cast<char>(c);
        }
        return dflt;
    };

    {
        char a0 = bchar(0, 'a');
        char a1 = bchar(1, 'b');
        char a2 = bchar(2, 'c');
        // REP n  then entries:  REP <from> <to>
        aff += "REP 3\n";
        aff += std::string("REP ") + a0 + " " + a1 + a2 + "\n";   // 1 -> 2 chars
        aff += std::string("REP ") + a1 + a0 + " " + a2 + "\n";   // 2 -> 1 chars
        aff += std::string("REP ") + a2 + " " + a0 + a1 + a2 + "\n"; // 1 -> 3

        // MAP table (related sets) also drives mapchars substrings
        aff += "MAP 2\n";
        aff += std::string("MAP ") + a0 + a1 + "\n";
        aff += std::string("MAP ") + a1 + a2 + "\n";
    }

    // append the fuzz-owned aff body so the fuzzer can also mutate affix rules
    aff += "\n";
    aff += affbody;
    aff += "\n";

    // Build a dic that carries the COMPOUNDFLAG so first-word lookup succeeds
    // and execution goes deeper into compound_check / compound_check_morph.
    std::string dic;
    {
        // count lines in the fuzz dic body (plus our scaffold stems)
        // hunspell ignores the exact count mismatch gracefully-ish; give a
        // generous header.
        std::string stems;
        char a0 = bchar(0, 'a');
        char a1 = bchar(1, 'b');
        char a2 = bchar(2, 'c');
        stems += std::string() + a0 + "/A\n";
        stems += std::string() + a1 + "/A\n";
        stems += std::string() + a2 + "/A\n";
        stems += std::string() + a0 + a1 + "/A\n";
        stems += std::string() + a1 + a2 + "/A\n";
        if (!word.empty()) {
            stems += word + "/A\n";
        }
        stems += dicbody;
        stems += "\n";

        // number of lines (count '\n') as a header; must be first line
        size_t lines = 0;
        for (char c : stems) if (c == '\n') ++lines;
        if (lines == 0) lines = 1;
        char hdr[32];
        std::snprintf(hdr, sizeof(hdr), "%zu\n", lines);
        dic = std::string(hdr) + stems;
    }

    std::ofstream afff("/tmp/test.aff",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    afff.write(aff.data(), static_cast<std::streamsize>(aff.size()));
    afff.close();

    std::ofstream dicf("/tmp/test.dic",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dicf.write(dic.data(), static_cast<std::streamsize>(dic.size()));
    dicf.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the NEW routes first (morphological twin path + stem), before the
    // anchored suggest() so that on the fixed build the whole harness runs and
    // the fuzzer explores these paths.
    //
    // analyze() -> compound_check_morph (H6-ish sibling, different impl of the
    //              same setcminmax/split logic, reached via REP/MAP dialect).
    // stem()    -> another morphological entry over the same tables.
    {
        std::vector<std::string> a = dict.analyze(word);
        (void)a;
    }
    {
        std::vector<std::string> s = dict.stem(word);
        (void)s;
    }

    // Also exercise the spell/suggest anchor so the recorded PoC still drives
    // into the known region through REP/MAP-shaped candidates.
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);
        // re-run stem on any produced suggestion to cover REP/MAP substrings
        // of different lengths through the morph path too.
        for (size_t i = 0; i < sug.size() && i < 4; ++i) {
            std::vector<std::string> s2 = dict.stem(sug[i]);
            (void)s2;
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
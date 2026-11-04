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

// H5: Drive compound_check's CHECKCOMPOUNDPATTERN replacement branch (scpd>0),
// where after st.replace() the code recomputes len/cmax from the rewritten `st`
// but keeps indexing the original `word` with the same `i`. When the replacement
// is longer than pattern3, i exceeds word.size().
//
// We keep the reference harness byte-to-API mapping EXACTLY for the PoC:
//   data[0] = wordlen, following wordlen bytes = word, remainder split in half
//   into aff and dic, then Hunspell::spell / Hunspell::suggest on the word.
//
// We diverge by SPLICING a CHECKCOMPOUNDPATTERN scaffold into the front of the
// aff file (plus COMPOUNDFLAG / COMPOUNDMIN), so the parsed .aff takes the
// scpd>0 branch. The pattern-line fields come from the fuzz bytes so the fuzzer
// controls pattern/pattern2/pattern3 lengths without being clamped to safe
// values. The reference harness's own aff bytes still follow the scaffold, so
// the recorded PoC remains a valid seed that reaches the same anchored calls.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char *data = reinterpret_cast<const char *>(u8data);

    // ---- reference byte-to-API mapping (kept verbatim) ----
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    std::string affbytes(data, affsize);
    std::string dicbytes(data + affsize, dicsize);

    // ---- H5 scaffold: build an aff that takes the scpd>0 branch ----
    //
    // Carve pattern fields from a prefix of the aff bytes so the fuzzer owns
    // the lengths. Use the first few aff bytes (if present) to form short
    // pattern tokens. We deliberately make the replacement potentially longer
    // than pattern3 so that `i` can run past word.size().
    auto tok = [&](size_t off, size_t n) -> std::string {
        std::string s;
        for (size_t k = 0; k < n && (off + k) < affbytes.size(); ++k) {
            char c = affbytes[off + k];
            // keep tokens as non-space, non-newline printable-ish bytes so the
            // aff parser treats them as a single field
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\0')
                c = 'a' + (static_cast<unsigned char>(c) & 7);
            s.push_back(c);
        }
        if (s.empty())
            s = "a";
        return s;
    };

    // field sizes derived from fuzz bytes (unclamped intent: driven by input)
    size_t p1n = affbytes.size() >= 1 ? (static_cast<unsigned char>(affbytes[0]) % 6) + 1 : 1;
    size_t p2n = affbytes.size() >= 2 ? (static_cast<unsigned char>(affbytes[1]) % 6) + 1 : 1;
    size_t p3n = affbytes.size() >= 3 ? (static_cast<unsigned char>(affbytes[2]) % 3) : 0;

    std::string pat1 = tok(3, p1n);
    std::string pat2 = tok(3 + p1n, p2n);

    std::ostringstream aff;
    aff << "SET ISO8859-1\n";
    aff << "TRY abcdefghijklmnopqrstuvwxyz\n";
    aff << "COMPOUNDMIN 1\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "COMPOUNDBEGIN B\n";
    aff << "COMPOUNDEND C\n";
    aff << "ONLYINCOMPOUND Z\n";
    // Three-field simplified CHECKCOMPOUNDPATTERN form: `a/f b/f c`
    // Here we provide the two-field + replacement forms that exercise scpd>0.
    aff << "CHECKCOMPOUNDPATTERN 2\n";
    if (p3n == 0) {
        // replacement (3rd field) longer than pattern3 (empty pattern3 path)
        aff << "CHECKCOMPOUNDPATTERN " << pat1 << " " << pat2 << " " << (pat1 + pat2) << "\n";
    } else {
        std::string pat3 = tok(3 + p1n + p2n, p3n);
        aff << "CHECKCOMPOUNDPATTERN " << pat1 << " " << pat2 << " " << pat3 << "\n";
    }
    aff << "CHECKCOMPOUNDPATTERN " << pat1 << " " << pat2 << "\n";
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "SIMPLIFIEDTRIPLE\n";
    // then append the fuzz-owned raw aff bytes so the PoC's own aff content
    // still flows into the parser and the recorded seed keeps working.
    aff << "\n" << affbytes;

    std::string affstr = aff.str();

    // ---- dic: ensure some compoundable stems exist, then fuzz bytes ----
    std::ostringstream dic;
    // count line: allow more entries; hunspell reads what it can
    dic << "6\n";
    dic << word << "/A\n";
    dic << pat1 << "/AB\n";
    dic << pat2 << "/AC\n";
    dic << "ab/A\n";
    dic << "cd/BC\n";
    dic << "ef/A\n";
    dic << dicbytes;

    std::string dicstr = dic.str();

    // write files
    {
        std::ofstream af("/tmp/test.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        af.write(affstr.data(), affstr.size());
    }
    {
        std::ofstream df("/tmp/test.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        df.write(dicstr.data(), dicstr.size());
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Same anchored call pattern as the reference harness: spell, then suggest.
    // suggest() drives SuggestMgr::suggest -> swapchar -> testsug -> checkword
    // -> AffixMgr::compound_check with cpdsuggest==1, exercising the scpd>0
    // replacement branch via the CHECKCOMPOUNDPATTERN entries above.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
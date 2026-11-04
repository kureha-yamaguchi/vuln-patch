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

// H2: SuggestMgr::swapchar_utf
//
// Root cause: AffixMgr::compound_check indexes the candidate `word` using a
// split index `i` (and i+1 / i-1) that can drift past the end of the string,
// via the UTF-8 continuation-byte skip loop and via CHECKCOMPOUNDPATTERN
// replacement growing `st`. We drive the UTF-8 twin of the PoC path:
// SET UTF-8 dictionary with compounding enabled, so Hunspell::suggest ->
// SuggestMgr::suggest takes the utf8 branch (swapchar_utf etc.), feeding
// multibyte candidates into checkword(cpdsuggest=1) -> compound_check where the
// continuation skip loop advances i toward/over cmax.
//
// Anchor: keep the reference harness's bytes-to-API mapping (first byte = word
// length, remainder = aff/dic payload). But we SYNTHESISE the .aff so it is
// always a UTF-8 compounding dialect, splicing the fuzzer-owned bytes into the
// fields that matter (COMPOUNDMIN, CHECKCOMPOUNDPATTERN pattern strings, dic
// stems). This starts the fuzzer inside the right dialect.

static std::string sanitize_line(const std::string& in) {
    // strip newlines / NULs so we don't accidentally break the aff/dic grammar
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        if (c == '\n' || c == '\r' || c == '\0')
            continue;
        out.push_back(c);
    }
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    // --- carve, mirroring reference harness anchor (first byte = word len) ---
    size_t wordlen = data[0];
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // The rest of the bytes become the compounding payload: we carve a
    // COMPOUNDMIN value, three CHECKCOMPOUNDPATTERN pieces, and dic stems from
    // it. Give the fuzzer the whole range for the controlling fields.
    uint8_t cpdmin = 0;
    if (rem >= 1) {
        cpdmin = p[0];
        ++p;
        --rem;
    }
    // Keep COMPOUNDMIN in the aff-parser-accepted numeric form but DO NOT clamp
    // to a "safe" value: 0..255 all allowed, small values are the interesting
    // ones (they shift cmin/cmax so the split index can run off the end).
    int compoundmin = static_cast<int>(cpdmin);

    // Split the remaining bytes into pattern pieces and dic stems.
    std::string rest(reinterpret_cast<const char*>(p), rem);

    size_t third = rest.size() / 3;
    std::string pat1 = sanitize_line(rest.substr(0, third));
    std::string pat2 = sanitize_line(rest.substr(third, third));
    std::string pat3rest = rest.substr(2 * third);
    std::string pat3 = sanitize_line(pat3rest.substr(0, pat3rest.size() / 2));
    std::string stems = pat3rest.substr(pat3rest.size() / 2);

    // Avoid empty / degenerate pattern tokens that the aff parser rejects.
    if (pat1.empty()) pat1 = "a";
    if (pat2.empty()) pat2 = "b";
    // pattern3 is allowed to be empty in the grammar; keep whatever we got.

    // --- synthesise the UTF-8 compounding .aff ---
    std::ostringstream aff;
    aff << "SET UTF-8\n";
    aff << "COMPOUNDFLAG X\n";
    aff << "COMPOUNDBEGIN Y\n";
    aff << "COMPOUNDEND Z\n";
    aff << "COMPOUNDMIN " << compoundmin << "\n";
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "SIMPLIFIEDTRIPLE\n";
    aff << "CHECKCOMPOUNDPATTERN 1\n";
    // CHECKCOMPOUNDPATTERN <endchars> <beginchars> [replacement]
    // A replacement longer than pattern3 grows `st` beyond `word`.
    aff << "CHECKCOMPOUNDPATTERN " << pat1 << " " << pat2;
    if (!pat3.empty())
        aff << " " << pat3;
    aff << "\n";

    // --- synthesise the .dic ---
    // Build stem lines carrying the compound flags so first-part lookups can
    // succeed. Each non-empty sanitized token becomes a stem/XYZ entry.
    std::ostringstream dicbody;
    size_t ndic = 0;
    {
        std::string cur;
        for (size_t i = 0; i <= stems.size(); ++i) {
            char c = (i < stems.size()) ? stems[i] : '\n';
            if (c == '\n' || c == '\r' || c == '\0' || c == ' ' || c == '\t') {
                std::string tok = sanitize_line(cur);
                cur.clear();
                if (!tok.empty()) {
                    dicbody << tok << "/XYZ\n";
                    ++ndic;
                }
            } else {
                cur.push_back(c);
            }
        }
    }
    // Always include the word itself (and the pattern tokens) as stems so the
    // compound-part lookups have something to find.
    dicbody << sanitize_line(word.empty() ? std::string("x") : word) << "/XYZ\n";
    ++ndic;
    dicbody << pat1 << "/XYZ\n";
    ++ndic;
    dicbody << pat2 << "/XYZ\n";
    ++ndic;

    std::ostringstream dic;
    dic << ndic << "\n" << dicbody.str();

    // --- write to temp files (same approach as reference harness) ---
    {
        std::ofstream afff("/tmp/h2.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = aff.str();
        afff.write(s.data(), static_cast<std::streamsize>(s.size()));
    }
    {
        std::ofstream dicf("/tmp/h2.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = dic.str();
        dicf.write(s.data(), static_cast<std::streamsize>(s.size()));
    }

    // --- drive the real public API into the touched region ---
    Hunspell dict("/tmp/h2.aff", "/tmp/h2.dic");

    // Same bytes-to-API mapping as the reference harness: feed `word` to spell,
    // and when it is misspelled, into suggest (which reaches SuggestMgr::suggest
    // -> swapchar_utf -> testsug -> checkword(cpdsuggest=1) -> compound_check).
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
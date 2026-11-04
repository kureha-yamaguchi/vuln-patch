/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* H2: SuggestMgr::swapchar_utf sibling harness.
 *
 * Root cause: AffixMgr::compound_check reads word[i]/word[i+1]/word.compare(i,..)
 * at a split index i driven by setcminmax (COMPOUNDMIN) and CHECKCOMPOUNDPATTERN
 * lengths, which are trusted from the .aff file and never re-checked against
 * word.size(). For UTF-8 dictionaries the extra continuation-byte skip
 *   for (; (st[i] & 0xc0) == 0x80; i++) ;
 * can advance i to/near cmax, and then the pattern3 compare reads past the
 * end of the candidate suggestion string. The PoC was 8-bit (swapchar); this
 * harness forces SET UTF-8 so the UTF-8 twin swapchar_utf feeds re-encoded
 * candidates into testsug -> checkword(cpdsuggest=1) -> compound_check.
 *
 * Route divergence from the reference harness:
 *  - builds a UTF-8 .aff with compounding + CHECKCOMPOUNDPATTERN entries so the
 *    cpdsuggest path reaches compound_check along the utf8 branch;
 *  - the word carries multibyte sequences near its end so the continuation-skip
 *    loop can move i;
 *  - COMPOUNDMIN, pattern lengths and the word bytes are all carved from the
 *    fuzz input and given to libFuzzer un-clamped.
 */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // --- carve controlling fields from the first bytes ---
    // byte 0 : word length (same bytes-to-API mapping idea as the reference
    //          harness: first byte is the word length).
    size_t p = 0;
    int wordlen = data[p++];

    // byte 1 : COMPOUNDMIN value (full 0..255 range, un-clamped)
    int cpdmin = data[p++];

    // byte 2,3 : pattern3 length and pattern length for a CHECKCOMPOUNDPATTERN
    //            entry (these drive the st growth / past-end index)
    int pat3len = data[p++];
    int patlen  = data[p++];

    // byte 4 : how many stems to emit from the payload
    int nstems = data[p++];

    // bytes 5.. : payload used for pattern bytes, stems, and the word
    if ((size_t)wordlen > size - p)
        return 0;

    std::string word(reinterpret_cast<const char*>(data + p),
                     (size_t)wordlen);
    const uint8_t *rest = data + p + wordlen;
    size_t restsize = size - p - wordlen;

    // Clamp only the *lengths used to slice our own payload buffer*, not the
    // controlling .aff numeric fields (cpdmin stays full-range in the file).
    if (pat3len > 16) pat3len = pat3len % 17;
    if (patlen  > 16) patlen  = patlen  % 17;
    if (nstems  > 32) nstems  = nstems  % 33;

    // Helper to pull bytes from the remaining payload as printable-ish word
    // material. We keep raw bytes (so multibyte UTF-8 continuation bytes can
    // appear) but avoid NUL / whitespace which would terminate aff/dic lines.
    size_t cursor = 0;
    auto take = [&](int n) -> std::string {
        std::string s;
        for (int k = 0; k < n; ++k) {
            uint8_t c = restsize ? rest[cursor % restsize] : 0x41;
            ++cursor;
            if (c == '\n' || c == '\r' || c == '\0' || c == ' ' || c == '\t')
                c = 0x80 | (c & 0x3f); // turn into a continuation-ish byte
            s.push_back(static_cast<char>(c));
        }
        return s;
    };

    // --- build the UTF-8 .aff in memory, then write it out ---
    std::ostringstream aff;
    aff << "SET UTF-8\n";
    aff << "TRY abcdefghij\n";
    aff << "COMPOUNDFLAG X\n";
    aff << "COMPOUNDMIN " << cpdmin << "\n";
    aff << "ONLYMAXDIFF 0\n";
    aff << "MAXCPDSUGS 5\n";

    // CHECKCOMPOUNDPATTERN: emit two entries. The replacement form (3 fields)
    // is what grows st beyond word and recomputes len/cmax; the pattern3
    // length relative to cpdmin is the knob that pushes i past the end.
    std::string pat  = take(patlen  ? patlen  : 1);
    std::string pat2 = take(patlen  ? patlen  : 1);
    std::string pat3 = take(pat3len ? pat3len : 1);
    std::string repl = take((patlen ? patlen : 1) + 2); // longer than pattern3
    aff << "CHECKCOMPOUNDPATTERN 2\n";
    aff << "CHECKCOMPOUNDPATTERN " << pat << " " << pat2 << " " << pat3 << "\n";
    aff << "CHECKCOMPOUNDPATTERN " << pat << " " << pat2 << "\n";

    // Also enable the triple-letter indexing path (word[i-1]/word[i]/word[i+1]).
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "SIMPLIFIEDTRIPLE\n";

    std::ofstream afff("/tmp/h2_test.aff",
                       std::ios_base::out | std::ios_base::trunc |
                       std::ios_base::binary);
    std::string affstr = aff.str();
    afff.write(affstr.data(), (std::streamsize)affstr.size());
    afff.close();

    // --- build the .dic: stems that carry the compound flag X ---
    std::ostringstream dic;
    // We'll emit nstems+1 entries (at least 1).
    int emit = nstems + 1;
    dic << emit << "\n";
    for (int s = 0; s < emit; ++s) {
        std::string stem = take(1 + (int)(cursor % 6));
        // Must be non-empty, no spaces/newlines (take() guarantees this).
        if (stem.empty())
            stem = "a";
        dic << stem << "/X\n";
    }
    std::ofstream dicf("/tmp/h2_test.dic",
                       std::ios_base::out | std::ios_base::trunc |
                       std::ios_base::binary);
    std::string dicstr = dic.str();
    dicf.write(dicstr.data(), (std::streamsize)dicstr.size());
    dicf.close();

    // --- drive the real public API ---
    Hunspell dict("/tmp/h2_test.aff", "/tmp/h2_test.dic");

    // Anchor: same mode as the PoC (spell -> suggest). suggest() is what
    // reaches SuggestMgr::suggest -> swapchar_utf -> ... -> compound_check
    // under the UTF-8 branch forced by SET UTF-8 above.
    if (!dict.spell(word)) {
        dict.suggest(word);
    }

    // EXPLORE: re-enter the same parsed state through the morphological twins
    // so the fuzzer can also drive the UTF-8 compound candidate path via
    // analyze/stem (different route into the same region) on the fixed build
    // after the known suggest crash is gone.
    dict.analyze(word);
    dict.stem(word);

    return 0;
}
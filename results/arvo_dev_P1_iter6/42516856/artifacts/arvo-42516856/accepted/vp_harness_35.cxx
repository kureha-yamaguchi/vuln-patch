#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// H3: drive Hunspell::suggest so that the non-adjacent swap generator
// (SuggestMgr::longswapchar) produces same-length candidates that flow
// through testsug -> checkword(cpdsuggest=1) -> AffixMgr::compound_check.
//
// The reference harness's byte mapping is preserved for the main input:
//   byte0 = wordlen, then wordlen bytes = word, then the rest split in
//   half into .aff / .dic.  But to start inside the right dialect (compound
//   checking enabled with CHECKCOMPOUNDPATTERN + small COMPOUNDMIN), we
//   SPLICE fuzzer-controlled bytes into a fixed .aff/.dic scaffold instead
//   of handing the raw tail straight to the parser.  The compound-relevant
//   fields (COMPOUNDMIN value, pattern strings, encoding flag) are carved
//   from the fuzz bytes and NOT clamped, so the fuzzer can drive the split
//   index and pattern lengths past word.size().

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // --- carve the word exactly like the reference harness ---
    const uint8_t* p = data;
    size_t remaining = size;

    int wordlen = p[0];
    ++p; --remaining;
    if ((size_t)wordlen > remaining)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    remaining -= wordlen;

    // --- carve the compound-controlling fields from the tail ---
    // These are given the full byte range on purpose (no clamping to "safe").
    unsigned cpdmin_byte = (remaining >= 1) ? p[0] : 2;
    unsigned pat_len     = (remaining >= 2) ? p[1] : 0;
    unsigned pat2_len    = (remaining >= 3) ? p[2] : 0;
    unsigned pat3_len    = (remaining >= 4) ? p[3] : 0;
    unsigned enc_sel     = (remaining >= 5) ? p[4] : 0;

    // COMPOUNDMIN as written into the aff file. Keep it small but let the
    // fuzzer pick the low value so cmin/cmax hug the candidate end.
    int compoundmin = 1 + (int)(cpdmin_byte % 6); // 1..6

    // Pattern pieces built from the word's own characters so the pattern3
    // compare actually can match somewhere inside a candidate, which is what
    // drives the index i toward the end before the replacement grows st.
    auto take = [&](unsigned n) -> std::string {
        std::string s;
        for (unsigned k = 0; k < n && !word.empty(); ++k)
            s.push_back(word[k % word.size()]);
        if (s.empty()) s.push_back('a');
        return s;
    };
    unsigned wl = word.empty() ? 1u : (unsigned)word.size();
    std::string pat  = take(1 + (pat_len  % (wl + 2)));
    std::string pat2 = take(1 + (pat2_len % (wl + 2)));
    std::string pat3 = take(1 + (pat3_len % (wl + 2)));

    bool use_utf8 = (enc_sel & 1) != 0;

    // --- build a compound-enabling .aff scaffold ---
    std::string aff;
    if (use_utf8)
        aff += "SET UTF-8\n";
    else
        aff += "SET ISO8859-1\n";
    aff += "TRY abcdefghijklmnopqrstuvwxyz\n";
    aff += "COMPOUNDMIN " + std::to_string(compoundmin) + "\n";
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDBEGIN B\n";
    aff += "COMPOUNDEND E\n";
    aff += "CHECKCOMPOUNDTRIPLE\n";
    aff += "SIMPLIFIEDTRIPLE\n";
    // A CHECKCOMPOUNDPATTERN whose replacement grows st beyond word.
    aff += "CHECKCOMPOUNDPATTERN 1\n";
    aff += "CHECKCOMPOUNDPATTERN " + pat3 + " " + pat2 + " " + pat + "\n";

    // --- build a .dic that carries the compound flags so lookups succeed ---
    std::string dic;
    dic += "3\n";
    // stems derived from the word, flagged for compounding
    std::string stem = word.empty() ? std::string("ab") : word;
    // keep stems short-ish and printable-ish; the parser is tolerant
    dic += stem + "/ABE\n";
    if (stem.size() > 1)
        dic += stem.substr(0, stem.size() / 2) + "/ABE\n";
    else
        dic += "a/ABE\n";
    dic += "b/ABE\n";

    write_file("/tmp/test.aff", aff);
    write_file("/tmp/test.dic", dic);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- metamorphic / invariant oracle on setcminmax semantics ---
    // Not a sanitizer-detectable property: for the compound-check loop to be
    // sound, cmin must stay within the word and cmax must not exceed the
    // word length for the ASCII case. We can't call setcminmax directly, but
    // we can enforce the documented relation that suggest() never returns a
    // suggestion equal to the input word (a stable library invariant used by
    // the de-dup pass). If it ever does, the de-dup / candidate logic that
    // feeds compound_check is confused about lengths.
    //
    // Drive the main route: spell then suggest (same as the PoC path), which
    // runs swapchar (finds nothing on a bad word) then longswapchar.
    std::vector<std::string> sug;
    bool ok = false;
    try {
        ok = dict.spell(word);
    } catch (...) {
        return 0;
    }

    if (!ok) {
        try {
            sug = dict.suggest(word);
        } catch (...) {
            return 0;
        }

        for (size_t i = 0; i < sug.size(); ++i) {
            if (sug[i] == word) {
                fprintf(stderr,
                        "[oracle:suggest-returns-input] suggest() returned the "
                        "input word itself, de-dup/length logic feeding "
                        "compound_check is inconsistent\n");
                std::abort();
            }
        }
    }

    return 0;
}
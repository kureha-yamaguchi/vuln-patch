#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// H6: drive AffixMgr::compound_check_morph via Hunspell::analyze / Hunspell::stem.
//
// Root cause: compound_check(_morph) trusts that the split index i (and i+1,
// i-1) stays inside `word`. CHECKCOMPOUNDPATTERN replacements grow `st` and
// recompute len/cmax, and COMPOUNDMIN sets cmin/cmax, so pattern3 compares and
// triple-letter reads can run past word.size(). The morph twin mirrors the same
// loop, so we exercise it through analyze()/stem() instead of the suggest path.
//
// We synthesize a compound-enabling .aff whose COMPOUNDMIN and
// CHECKCOMPOUNDPATTERN fields are carved straight from the fuzz bytes (NOT
// clamped), splice the fuzzed word into the .dic as a compound stem, and then
// drive analyze()/stem() first (new route) before the anchoring suggest().

static std::string carve_token(const uint8_t*& p, size_t& n, size_t maxlen) {
    // length byte then that many bytes, filtered to printable-ish chars safe
    // for an .aff line (no newline/space so it stays one token).
    if (n == 0) return std::string();
    size_t want = p[0];
    ++p; --n;
    if (want > maxlen) want = maxlen;
    if (want > n) want = n;
    std::string out;
    out.reserve(want);
    for (size_t i = 0; i < want; ++i) {
        unsigned char c = p[i];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == 0)
            c = 'a' + (c % 26);
        out.push_back((char)c);
    }
    p += want; n -= want;
    if (out.empty()) out = "a";
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    const uint8_t* p = data;
    size_t n = size;

    // --- carve the word (same mapping spirit as the reference harness:
    //     first byte is a length, following bytes are the word) ---
    size_t wordlen = p[0];
    ++p; --n;
    if (wordlen > n)
        wordlen = n;
    std::string word((const char*)p, wordlen);
    p += wordlen; n -= wordlen;

    // --- carve the controlling .aff fields straight from the fuzz bytes ---
    // COMPOUNDMIN value: give the fuzzer the whole byte range (0..255), do NOT
    // clamp to a "safe" minimum; a small cpdmin relative to pattern3 length is
    // exactly what drives i past the candidate end.
    int cpdmin = 1;
    if (n > 0) { cpdmin = (int)p[0]; ++p; --n; }

    // CHECKCOMPOUNDPATTERN: pattern / pattern2 / pattern3 (/ replacement).
    // A replacement longer than pattern3 grows st beyond word in the morph twin.
    std::string pat  = carve_token(p, n, 8);
    std::string pat2 = carve_token(p, n, 8);
    std::string pat3 = carve_token(p, n, 8);
    std::string repl = carve_token(p, n, 16);

    // Compound flag char carried by the dic stems.
    char cflag = 'X';
    if (n > 0) { unsigned char c = p[0]; ++p; --n; if (c >= 'A' && c <= 'Z') cflag_set: cflag = c; else cflag = 'X'; (void)0; }
    (void)0;
    std::string cflagS(1, cflag);

    // --- build the compound-enabling .aff ---
    std::ostringstream aff;
    aff << "SET ISO8859-1\n";
    aff << "TRY abc\n";
    aff << "COMPOUNDMIN " << cpdmin << "\n";
    aff << "COMPOUNDFLAG " << cflagS << "\n";
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "SIMPLIFIEDTRIPLE\n";
    // one CHECKCOMPOUNDPATTERN entry with carved pattern pieces + replacement
    aff << "CHECKCOMPOUNDPATTERN 1\n";
    aff << "CHECKCOMPOUNDPATTERN " << pat << " " << pat2 << " " << pat3
        << " " << repl << "\n";
    std::string affs = aff.str();

    // --- build the .dic: stems carrying the compound flag so first-part
    //     lookup during compound_check_morph can succeed, plus morph fields
    //     (st:/po:) so the morphological path produces output. ---
    std::ostringstream dic;
    dic << "4\n";
    // the fuzzed word itself as a compound-flagged stem with morph fields
    {
        std::string w = word.empty() ? std::string("aa") : word;
        // strip newlines from w for a single dic line
        for (size_t i = 0; i < w.size(); ++i)
            if (w[i] == '\n' || w[i] == '\r') w[i] = 'a';
        dic << w << "/" << cflagS << " st:" << w << " po:noun\n";
    }
    dic << "aa/" << cflagS << " st:aa po:noun\n";
    dic << "bb/" << cflagS << " st:bb po:noun\n";
    // a stem whose text includes the pattern pieces, to help the pattern
    // replacement path engage during morph compound checking
    {
        std::string w = pat + pat2;
        for (size_t i = 0; i < w.size(); ++i)
            if (w[i] == '\n' || w[i] == '\r' || w[i] == ' ') w[i] = 'a';
        if (w.empty()) w = "cc";
        dic << w << "/" << cflagS << " st:" << w << " po:noun\n";
    }
    std::string dics = dic.str();

    // --- write to temp files (library consumes paths; mirror reference) ---
    {
        std::ofstream af("/tmp/h6.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        af.write(affs.data(), (std::streamsize)affs.size());
    }
    {
        std::ofstream df("/tmp/h6.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        df.write(dics.data(), (std::streamsize)dics.size());
    }

    Hunspell dict("/tmp/h6.aff", "/tmp/h6.dic");

    if (word.empty())
        return 0;

    // --- NEW ROUTE FIRST: morphological analysis path (compound_check_morph) ---
    // These drive the same word through analyze()/stem(), which route into the
    // morphological twin of compound_check with the same cmin/cmax and
    // CHECKCOMPOUNDPATTERN indexing. Run before the anchored suggest so that on
    // the fixed build (where the suggest crash is gone) the morph route is still
    // explored.
    {
        std::vector<std::string> morph = dict.analyze(word);
        (void)morph;
    }
    {
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;

        // Feed the stem results back through analyze (re-entrant use), letting
        // morph-derived strings whose length differs from the original reach
        // compound_check_morph again.
        for (size_t i = 0; i < stems.size() && i < 4; ++i) {
            std::vector<std::string> m2 = dict.analyze(stems[i]);
            (void)m2;
        }
    }

    // --- ANCHOR: original suggest-path crash site, kept as the anchor so the
    //     recorded PoC remains a valid seed for this harness. ---
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    return 0;
}
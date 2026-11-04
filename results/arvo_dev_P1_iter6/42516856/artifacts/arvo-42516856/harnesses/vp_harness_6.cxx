#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// Carve helper: read a length-prefixed slice from (p, remaining).
static std::string take_slice(const uint8_t*& p, size_t& remaining, size_t want) {
    if (want > remaining) want = remaining;
    std::string s(reinterpret_cast<const char*>(p), want);
    p += want;
    remaining -= want;
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Need at least: 1 byte wordlen + a few header/field bytes.
    if (size < 8)
        return 0;

    const uint8_t* p = data;
    size_t remaining = size;

    // ---- 1) carve the word exactly like the reference harness ----
    // first byte = word length (keep the PoC bytes-to-API mapping intact)
    int wordlen = p[0];
    ++p; --remaining;
    if ((size_t)wordlen > remaining)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    remaining -= wordlen;

    // ---- 2) carve fuzzer-owned fields for the .aff scaffold ----
    // The fuzzer owns:
    //   - the TRY characters (drives forgotchar candidate generation)
    //   - the two CHECKCOMPOUNDPATTERN entries (pattern3 / replacement lengths)
    //   - the COMPOUNDMIN digit
    //   - a chunk of dictionary stems
    // Give libFuzzer the whole range for these; do NOT clamp to "safe" values.

    // One byte selects COMPOUNDMIN (cpdmin -> cmin/cmax via setcminmax).
    unsigned char cmin_sel = remaining ? p[0] : 1;
    if (remaining) { ++p; --remaining; }
    int cpdmin = (cmin_sel % 7) + 1; // 1..7

    // length byte for TRY characters
    size_t try_len = remaining ? (p[0] % 32) : 4;
    if (remaining) { ++p; --remaining; }
    std::string try_chars = take_slice(p, remaining, try_len);
    // sanitize TRY: strip newlines so the .aff line stays one line
    for (char& c : try_chars) {
        if (c == '\n' || c == '\r' || c == '\0') c = 'a';
    }
    if (try_chars.empty())
        try_chars = "abcdefghij";

    // CHECKCOMPOUNDPATTERN entry 1: pattern / pattern2 / pattern3
    auto carve_token = [&](size_t maxlen) -> std::string {
        size_t l = remaining ? (p[0] % (maxlen + 1)) : 0;
        if (remaining) { ++p; --remaining; }
        std::string t = take_slice(p, remaining, l);
        for (char& c : t) {
            if (c == '\n' || c == '\r' || c == '\0' || c == ' ' || c == '\t')
                c = 'x';
        }
        return t;
    };

    std::string pat1  = carve_token(6);
    std::string pat1b = carve_token(6);
    std::string pat1c = carve_token(6); // pattern3: replacement longer than this grows st

    std::string pat2  = carve_token(6);
    std::string pat2b = carve_token(6);
    std::string pat2c = carve_token(6);

    // Remaining bytes feed extra dictionary stems.
    std::string dic_extra = take_slice(p, remaining, remaining);

    // ---- 3) build the .aff container with fixed compound-enabling header ----
    // Fixed magic/branch bytes: SET, flag declarations, COMPOUNDMIN, TRY,
    // CHECKCOMPOUNDPATTERN entries, and compound flags so get_compound() is true.
    std::string aff;
    aff += "SET ISO8859-1\n";
    aff += "TRY " + try_chars + "\n";
    aff += "COMPOUNDMIN " + std::to_string(cpdmin) + "\n";
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDBEGIN B\n";
    aff += "COMPOUNDMIDDLE C\n";
    aff += "COMPOUNDEND D\n";
    aff += "CHECKCOMPOUNDTRIPLE\n";
    aff += "SIMPLIFIEDTRIPLE\n";
    aff += "ONLYMAXDIFF\n";
    aff += "MAXCPDSUGS 100\n";

    // CHECKCOMPOUNDPATTERN section: count + entries.
    // Only emit entries that have non-empty fields usable as a pattern line.
    std::vector<std::string> cpd_lines;
    if (!pat1.empty() || !pat1b.empty() || !pat1c.empty()) {
        std::string a = pat1.empty()  ? "x"  : pat1;
        std::string b = pat1b.empty() ? "y"  : pat1b;
        std::string c = pat1c.empty() ? "z"  : pat1c;
        // form: pattern pattern2 pattern3  (3-field variant exercises replacement path)
        cpd_lines.push_back("CHECKCOMPOUNDPATTERN " + a + " " + b + " " + c);
    }
    if (!pat2.empty() || !pat2b.empty() || !pat2c.empty()) {
        std::string a = pat2.empty()  ? "p"  : pat2;
        std::string b = pat2b.empty() ? "q"  : pat2b;
        cpd_lines.push_back("CHECKCOMPOUNDPATTERN " + a + " " + b);
    }
    if (!cpd_lines.empty()) {
        aff += "CHECKCOMPOUNDPATTERN " + std::to_string(cpd_lines.size()) + "\n";
        for (auto& l : cpd_lines)
            aff += l + "\n";
    }

    // ---- 4) build the .dic container ----
    // Stems must carry the compound flags so the first-part lookup succeeds.
    // Base the stems on the word itself (and prefixes of it) so compound_check's
    // first-word lookup can succeed and drive deeper into the i/cmin/cmax loop.
    std::vector<std::string> stems;
    if (!word.empty()) {
        std::string cleaned = word;
        for (char& c : cleaned) {
            if (c == '\n' || c == '\r' || c == '\0' || c == ' ' || c == '\t')
                c = 'a';
        }
        stems.push_back(cleaned + "/ABCD");
        // short prefixes too, so compound splits near cpdmin match
        for (size_t l = 1; l <= cleaned.size() && l <= 5; ++l) {
            stems.push_back(cleaned.substr(0, l) + "/ABCD");
        }
    }
    // extra fuzzer-supplied stems, one per line
    {
        std::string cur;
        for (char c : dic_extra) {
            if (c == '\n') {
                if (!cur.empty()) { stems.push_back(cur + "/ABCD"); cur.clear(); }
            } else if (c == '\0' || c == '\r') {
                // skip
            } else {
                cur += c;
            }
            if (cur.size() > 40) { stems.push_back(cur + "/ABCD"); cur.clear(); }
        }
        if (!cur.empty())
            stems.push_back(cur + "/ABCD");
    }
    if (stems.empty())
        stems.push_back("aaa/ABCD");

    std::string dic;
    dic += std::to_string(stems.size()) + "\n";
    for (auto& s : stems)
        dic += s + "\n";

    // ---- 5) write containers and construct the dictionary ----
    {
        std::ofstream af("/tmp/h4.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        af.write(aff.data(), (std::streamsize)aff.size());
    }
    {
        std::ofstream df("/tmp/h4.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        df.write(dic.data(), (std::streamsize)dic.size());
    }

    Hunspell dict("/tmp/h4.aff", "/tmp/h4.dic");

    // ---- 6) NEW ROUTE: drive the parsed state through morphological entry
    //         points (analyze/stem) that the accepted harnesses do not call,
    //         before the anchored suggest() call. These exercise the compound
    //         morphology paths on the same word/state. ----
    {
        std::vector<std::string> an = dict.analyze(word);
        (void)an;
        std::vector<std::string> st = dict.stem(word);
        (void)st;
    }

    // ---- 7) anchored route: suggest() -> SuggestMgr::suggest -> forgotchar
    //         -> testsug -> checkword(cpdsuggest=1) -> compound_check (H4). ----
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    // Also drive suggest on a one-byte-extended word to push the forgotchar
    // style length mismatch (candidate longer than base) through the same path
    // from a slightly different starting length.
    if (!word.empty()) {
        std::string w2 = word + word.substr(0, 1);
        std::vector<std::string> sug2 = dict.suggest(w2);
        (void)sug2;
    }

    return 0;
}
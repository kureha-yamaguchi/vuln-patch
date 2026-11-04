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
#include <unistd.h>

// H4: SuggestMgr::checkword reached from the length-changing suggestion
// generators (replchars / mapchars / longswapchar / badcharkey / extrachar /
// forgotchar / movechar / doubletwochars / capchars) on an 8-bit dictionary
// with TRY / KEY / REP / MAP tables and fuzz-controlled compound options
// (COMPOUNDMIN, CHECKCOMPOUNDPATTERN, triple/case/dup checks).

namespace {

struct Reader {
    const uint8_t* p;
    size_t n;
    uint8_t byte() {
        if (!n) return 0;
        uint8_t b = *p++;
        --n;
        return b;
    }
    int16_t i16() {
        uint16_t v = (uint16_t)byte();
        v = (uint16_t)(v | ((uint16_t)byte() << 8));
        return (int16_t)v;
    }
};

// 8-bit alphabet: small set so dictionary hits and pattern matches are likely,
// includes one Latin-1 letter and uppercase to exercise case paths.
static const char kAlpha[] = "abcdeabcdefghABC\xe9";

static char mapch(uint8_t b) {
    return kAlpha[b % (sizeof(kAlpha) - 1)];
}

// length-prefixed token mapped to the alphabet; minlen guaranteed
static std::string token(Reader& r, size_t minlen, size_t maxlen) {
    size_t len = r.byte() % (maxlen + 1);
    if (len < minlen) len = minlen;
    std::string s;
    for (size_t i = 0; i < len; ++i) s.push_back(mapch(r.byte()));
    return s;
}

static bool write_file(const std::string& path, const std::string& content) {
    std::ofstream f(path.c_str(), std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (!f) return false;
    f.write(content.data(), (std::streamsize)content.size());
    f.close();
    return true;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 8 || size > 4096)
        return 0;

    Reader r{data, size};

    uint8_t opts = r.byte();
    int16_t cpdmin = r.i16();       // full range, not clamped
    uint8_t counts = r.byte();
    uint8_t counts2 = r.byte();

    size_t npat = counts & 3;
    size_t nrep = (counts >> 2) & 7;
    size_t nmap = (counts >> 5) & 7;
    size_t ndic = 1 + (counts2 & 15);

    // ---- build .aff (8-bit dialect) ----
    std::string aff;
    aff += "SET ISO8859-1\n";
    aff += "TRY " + token(r, 1, 12) + "\n";
    aff += "KEY " + token(r, 1, 6) + "|" + token(r, 1, 6) + "\n";
    aff += "COMPOUNDFLAG X\n";
    if (opts & 0x01) aff += "COMPOUNDBEGIN B\n";
    if (opts & 0x02) aff += "COMPOUNDEND E\n";
    aff += "COMPOUNDMIN " + std::to_string((int)cpdmin) + "\n";
    if (opts & 0x04) aff += "CHECKCOMPOUNDTRIPLE\n";
    if (opts & 0x08) aff += "SIMPLIFIEDTRIPLE\n";
    if (opts & 0x10) aff += "CHECKCOMPOUNDCASE\n";
    if (opts & 0x20) aff += "CHECKCOMPOUNDDUP\n";
    if (opts & 0x40) aff += "CHECKCOMPOUNDREP\n";

    if (npat) {
        aff += "CHECKCOMPOUNDPATTERN " + std::to_string(npat) + "\n";
        for (size_t i = 0; i < npat; ++i) {
            std::string p1 = token(r, 1, 4);
            std::string p2 = token(r, 1, 4);
            std::string p3 = token(r, 0, 6);
            aff += "CHECKCOMPOUNDPATTERN " + p1 + " " + p2;
            if (!p3.empty()) aff += " " + p3;
            aff += "\n";
        }
    }
    if (nrep) {
        aff += "REP " + std::to_string(nrep) + "\n";
        for (size_t i = 0; i < nrep; ++i) {
            uint8_t a = r.byte();
            std::string from = token(r, 1, 4);
            std::string to = token(r, 0, 5);
            if (to.empty()) to = mapch(a);
            if (a & 0x40) from = "^" + from;
            if (a & 0x80) from += "$";
            aff += "REP " + from + " " + to + "\n";
        }
    }
    if (nmap) {
        aff += "MAP " + std::to_string(nmap) + "\n";
        for (size_t i = 0; i < nmap; ++i)
            aff += "MAP " + token(r, 2, 5) + "\n";
    }

    // ---- build .dic ----
    std::string dic = std::to_string(ndic) + "\n";
    static const char* kFlagSets[] = {"X", "XB", "XE", "BXE", "", "B", "E", "X"};
    for (size_t i = 0; i < ndic; ++i) {
        uint8_t f = r.byte();
        std::string w = token(r, 1, 6);
        const char* fl = kFlagSets[f & 7];
        dic += w;
        if (*fl) { dic += "/"; dic += fl; }
        dic += "\n";
    }

    // ---- word: rest of input; mapped or raw depending on opts bit ----
    std::string word;
    if (opts & 0x80) {
        size_t wl = r.n < 40 ? r.n : 40;
        word.assign((const char*)r.p, wl);
        for (size_t i = 0; i < word.size(); ++i)
            if (word[i] == '\0' || word[i] == '\n' || word[i] == '\r') word[i] = 'a';
    } else {
        size_t wl = r.n < 40 ? r.n : 40;
        for (size_t i = 0; i < wl; ++i) word.push_back(mapch(r.p[i]));
    }
    if (word.empty())
        return 0;

    static std::string affpath, dicpath;
    if (affpath.empty()) {
        char buf[64];
        snprintf(buf, sizeof(buf), "/tmp/h4fuzz_%d.aff", (int)getpid());
        affpath = buf;
        snprintf(buf, sizeof(buf), "/tmp/h4fuzz_%d.dic", (int)getpid());
        dicpath = buf;
    }
    if (!write_file(affpath, aff) || !write_file(dicpath, dic))
        return 0;

    Hunspell dict(affpath.c_str(), dicpath.c_str());

    // New route before the anchored suggest: input conversion and the
    // suffix-suggestion entry point on the same word.
    std::string converted;
    bool conv = dict.input_conv(word, converted);
    std::vector<std::string> ss = dict.suffix_suggest(word);
    (void)ss;

    if (!dict.spell(word)) {
        // Drives replchars/mapchars/longswapchar/badcharkey/extrachar/
        // forgotchar/movechar/doubletwochars -> testsug -> checkword(cpdsuggest=1)
        // -> compound_check on candidates whose length differs from word.
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }
    if (conv && converted != word && !converted.empty() && converted.size() < 64) {
        if (!dict.spell(converted)) {
            std::vector<std::string> sug2 = dict.suggest(converted);
            (void)sug2;
        }
    }

    return 0;
}
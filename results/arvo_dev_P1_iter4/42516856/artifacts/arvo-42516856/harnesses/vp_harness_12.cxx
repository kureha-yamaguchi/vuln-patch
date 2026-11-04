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

// Small cyclic byte source over the fuzz input (does not alter the
// reference byte-to-API mapping; it only reads the same bytes again).
struct ByteSrc {
    const uint8_t* p;
    size_t n;
    size_t pos;
    uint8_t next() {
        if (n == 0) return 0;
        uint8_t b = p[pos % n];
        ++pos;
        return b;
    }
};

static std::string alpha_str(ByteSrc& s, size_t maxlen, bool allow_empty) {
    static const char kAlpha[] = "abcd";
    size_t l = s.next() % (maxlen + 1);
    if (!allow_empty && l == 0) l = 1;
    std::string r;
    for (size_t i = 0; i < l; ++i) r.push_back(kAlpha[s.next() % 4]);
    return r;
}

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), content.size());
    f.close();
}

// H3: COMPOUNDRULE dialect + CHECKCOMPOUNDPATTERN, all fields from fuzz bytes.
static void explore_compoundrule(const uint8_t* buf, size_t n, const std::string& refword) {
    ByteSrc s{buf, n, 0};

    int cpdmin = (int)(int8_t)s.next();  // full range, including 0/negative
    uint8_t opts = s.next();

    // Rule string over {A,B,C,*,?,(,)}
    static const char kRule[] = "ABC*?()";
    size_t rl = 1 + s.next() % 8;
    std::string rule;
    for (size_t i = 0; i < rl; ++i) rule.push_back(kRule[s.next() % 7]);

    std::string aff;
    aff += "SET ISO8859-1\n";
    aff += "TRY abcd\n";
    aff += "COMPOUNDMIN " + std::to_string(cpdmin) + "\n";
    if (opts & 1) aff += "CHECKCOMPOUNDTRIPLE\n";
    if (opts & 2) aff += "SIMPLIFIEDTRIPLE\n";
    if (opts & 4) aff += "CHECKCOMPOUNDDUP\n";
    if (opts & 8) aff += "CHECKCOMPOUNDCASE\n";
    if (opts & 16) aff += "COMPOUNDFLAG C\n";
    aff += "COMPOUNDRULE 2\n";
    aff += "COMPOUNDRULE " + rule + "\n";
    aff += "COMPOUNDRULE AB*C\n";

    size_t np = 1 + s.next() % 3;
    aff += "CHECKCOMPOUNDPATTERN " + std::to_string(np) + "\n";
    for (size_t i = 0; i < np; ++i) {
        std::string p1 = alpha_str(s, 3, false);
        std::string p2 = alpha_str(s, 3, false);
        std::string p3 = alpha_str(s, 6, true);
        aff += "CHECKCOMPOUNDPATTERN " + p1 + " " + p2;
        if (!p3.empty()) aff += " " + p3;
        aff += "\n";
    }

    static const char* kFlags[] = {"A", "B", "C", "AB", "BC", "AC", "ABC"};
    size_t nd = 2 + s.next() % 6;
    std::string dic = std::to_string(nd) + "\n";
    for (size_t i = 0; i < nd; ++i) {
        dic += alpha_str(s, 4, false);
        dic += "/";
        dic += kFlags[s.next() % 7];
        dic += "\n";
    }

    write_file("/tmp/h3cr.aff", aff);
    write_file("/tmp/h3cr.dic", dic);

    // Probe word: built from the alphabet (three+ parts likely), length up to 20,
    // plus a raw truncated version of the reference word.
    std::string w = alpha_str(s, 20, false);
    std::string raw = refword.substr(0, 20);

    Hunspell h3("/tmp/h3cr.aff", "/tmp/h3cr.dic");
    if (!h3.spell(w)) {
        h3.stem(w);
        h3.suggest(w);
    }
    if (!raw.empty() && !h3.spell(raw))
        h3.suggest(raw);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    const uint8_t* whole = udata;
    size_t whole_size = size;

    if (size < 1)
        return 0;
    // identical to reference: char (signed) length byte
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::ofstream wrd("/tmp/test.word", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    wrd.write(data, wordlen);
    wrd.close();

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // New route on the same dictionary: stem() (analyze -> checkword -> compound paths)
    if (word.size() < 100)
        dict.stem(word);

    // New route H3: COMPOUNDRULE dialect dictionary carved from the same bytes
    explore_compoundrule(whole + 1, whole_size - 1, word);

    // Anchor: reference behaviour
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
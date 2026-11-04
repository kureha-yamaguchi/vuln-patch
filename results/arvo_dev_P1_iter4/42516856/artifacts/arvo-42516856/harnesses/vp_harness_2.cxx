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

// Read a length-prefixed token from the fuzz stream. Whitespace and NUL are
// mapped to '_' so the token stays a single aff-file field.
static std::string take_token(const uint8_t*& p, size_t& n, size_t maxlen,
                              const char* dflt) {
    if (n == 0)
        return dflt;
    size_t l = (size_t)(*p++) % (maxlen + 1);
    --n;
    if (l > n)
        l = n;
    std::string s;
    for (size_t i = 0; i < l; ++i) {
        char c = (char)p[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\0')
            c = '_';
        s.push_back(c);
    }
    p += l;
    n -= l;
    if (s.empty())
        s = dflt;
    return s;
}

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc |
                              std::ios_base::binary);
    f.write(content.data(), content.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4)
        return 0;

    const uint8_t* p = data;
    size_t n = size;

    // Controlling fields, full range (not clamped).
    int cpdmin = (int)(int8_t)p[0];  // COMPOUNDMIN, may be negative / 0 / 1 / large
    uint8_t opts = p[1];
    uint8_t npat = p[2] % 5;         // number of CHECKCOMPOUNDPATTERN entries
    p += 3;
    n -= 3;

    // COMPOUNDRULE strings (fuzzer-owned).
    std::string rule1 = take_token(p, n, 16, "AB*");
    std::string rule2 = take_token(p, n, 16, "A*B?C");

    // CHECKCOMPOUNDPATTERN table: endchars[/flag] beginchars[/flag] replacement
    std::vector<std::string> pats;
    for (int k = 0; k < npat; ++k) {
        std::string e = take_token(p, n, 8, "a");
        std::string b = take_token(p, n, 8, "b");
        std::string r = take_token(p, n, 8, "ab");
        pats.push_back(e + " " + b + " " + r);
    }

    // The word to check / suggest.
    std::string word;
    {
        if (n == 0)
            return 0;
        size_t wl = (size_t)(*p++) % 65;
        --n;
        if (wl > n)
            wl = n;
        word.assign((const char*)p, wl);
        p += wl;
        n -= wl;
        // keep the word a single token
        for (size_t i = 0; i < word.size(); ++i)
            if (word[i] == '\0' || word[i] == '\n' || word[i] == '\r')
                word[i] = 'a';
    }
    if (word.empty())
        return 0;

    // Build aff in the COMPOUNDRULE dialect.
    std::string aff;
    aff += (opts & 0x01) ? "SET UTF-8\n" : "SET ISO8859-1\n";
    aff += "TRY abcdefghijklmnopqrstuvwxyz\n";
    aff += "COMPOUNDMIN " + std::to_string(cpdmin) + "\n";
    aff += "COMPOUNDRULE 2\n";
    aff += "COMPOUNDRULE " + rule1 + "\n";
    aff += "COMPOUNDRULE " + rule2 + "\n";
    if (!pats.empty()) {
        aff += "CHECKCOMPOUNDPATTERN " + std::to_string(pats.size()) + "\n";
        for (size_t k = 0; k < pats.size(); ++k)
            aff += "CHECKCOMPOUNDPATTERN " + pats[k] + "\n";
    }
    if (opts & 0x02) aff += "CHECKCOMPOUNDTRIPLE\n";
    if (opts & 0x04) aff += "SIMPLIFIEDTRIPLE\n";
    if (opts & 0x08) aff += "CHECKCOMPOUNDCASE\n";
    if (opts & 0x10) aff += "CHECKCOMPOUNDDUP\n";
    if (opts & 0x20) aff += "COMPOUNDFLAG A\n";
    if (opts & 0x40) aff += "ONLYINCOMPOUND C\n";
    if (opts & 0x80) aff += "COMPOUNDWORDMAX 3\n";

    // Build dic: scaffold stems flagged A/B/C, then fuzzer-supplied lines.
    std::string dic_tail((const char*)p, n);
    std::string dic = "8\n";
    dic += "a/A\nb/B\nc/C\nab/AB\nba/BA\naa/A\nbb/B\nabc/ABC\n";
    dic += dic_tail;
    if (dic.empty() || dic[dic.size() - 1] != '\n')
        dic += "\n";

    write_file("/tmp/h3_cpdrule.aff", aff);
    write_file("/tmp/h3_cpdrule.dic", dic);

    Hunspell dict("/tmp/h3_cpdrule.aff", "/tmp/h3_cpdrule.dic");

    // New route: inject runtime stems carrying the COMPOUNDRULE flags taken
    // from the scaffold examples, so the first/second-word lookups in the
    // COMPOUNDRULE recursion can succeed on fuzzer-chosen pieces of the word.
    if (word.size() >= 2) {
        size_t half = word.size() / 2;
        std::string head = word.substr(0, half);
        std::string rest = word.substr(half);
        dict.add_with_affix(head, "a");   // flags A
        dict.add_with_affix(rest, "b");   // flags B
        if (rest.size() >= 2)
            dict.add_with_affix(rest.substr(rest.size() / 2), "c");  // flags C
    }

    // New route: morphological analysis of the same word through the
    // COMPOUNDRULE dialect before the suggestion path.
    std::vector<std::string> morph = dict.analyze(word);
    (void)morph;

    // Suggestion path: compound_check with words!=NULL (rwords buffer),
    // onlycpdrule recursion and pattern-replacement-grown len/cmax.
    std::vector<std::string> sugs = dict.suggest(word);
    (void)sugs;

    return 0;
}
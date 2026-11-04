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

// H3: COMPOUNDRULE dialect + CHECKCOMPOUNDPATTERN.
// The harness builds the aff container itself so libFuzzer starts inside the
// COMPOUNDRULE branch of AffixMgr::compound_check (words != NULL,
// onlycpdrule = 1, recursion for the 2nd/3rd part) and controls:
//   - COMPOUNDMIN (full 0..255 range, cpdmin -> cmin/cmax)
//   - the rule string
//   - CHECKCOMPOUNDPATTERN entries (pattern/pattern2/pattern3 lengths -> len/st)
//   - CHECKCOMPOUNDTRIPLE/SIMPLIFIEDTRIPLE/CHECKCOMPOUNDCASE/CHECKCOMPOUNDDUP
//   - dic stems carrying the rule flags A/B/C
//   - the word fed to stem/spell/suggest

static std::vector<std::string> split_lines(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (c == '\n') {
            out.push_back(cur);
            cur.clear();
        } else if (c == '\r' || c == '\0') {
            cur.push_back('x');
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

static std::string no_space(const std::string& s) {
    std::string r;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (c == ' ' || c == '\t')
            c = 'a';
        r.push_back(c);
    }
    return r;
}

static std::vector<std::string> tokens(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (c == ' ' || c == '\t') {
            if (!cur.empty()) {
                out.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty())
        out.push_back(cur);
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 4096)
        return 0;

    unsigned cpdmin = data[0];          // whole range, including 0/1/huge
    unsigned opts = data[1];            // option bits
    unsigned npat = data[2] % 5;        // number of CHECKCOMPOUNDPATTERN lines
    data += 3;
    size -= 3;

    std::string rest(reinterpret_cast<const char*>(data), size);
    std::vector<std::string> lines = split_lines(rest);

    // line 0: word, line 1: rule, next npat: patterns, rest: dic entries
    size_t li = 0;
    std::string word = lines.size() > li ? lines[li] : std::string();
    ++li;
    if (word.empty() || word.size() > 200)
        return 0;

    std::string rule = lines.size() > li ? no_space(lines[li]) : std::string();
    ++li;
    if (rule.empty())
        rule = "AB*";
    if (rule.size() > 64)
        rule.resize(64);

    std::vector<std::string> patlines;
    for (unsigned p = 0; p < npat; ++p, ++li) {
        std::vector<std::string> t;
        if (li < lines.size())
            t = tokens(lines[li]);
        std::string pl;
        if (t.size() >= 2) {
            pl = t[0] + " " + t[1];
            if (t.size() >= 3)
                pl += " " + t[2];
        } else {
            // default simplified pattern so replacement code runs
            pl = "o b z";
        }
        patlines.push_back(pl);
    }

    std::vector<std::string> dicents;
    static const char* const kFlags[] = {"/A", "/B", "/AB", "/C", "/ABC"};
    for (size_t k = 0; li < lines.size() && dicents.size() < 24; ++li, ++k) {
        std::string e = no_space(lines[li]);
        if (e.empty())
            continue;
        if (e.size() > 64)
            e.resize(64);
        if (e.find('/') == std::string::npos)
            e += kFlags[k % 5];
        dicents.push_back(e);
    }
    if (dicents.empty()) {
        dicents.push_back("fo/A");
        dicents.push_back("ba/B");
    }

    std::ostringstream aff;
    aff << "SET ISO8859-1\n";
    aff << "COMPOUNDMIN " << cpdmin << "\n";
    aff << "COMPOUNDRULE 2\n";
    aff << "COMPOUNDRULE " << rule << "\n";
    aff << "COMPOUNDRULE AB*C?\n";
    if (opts & 0x01) aff << "CHECKCOMPOUNDTRIPLE\n";
    if (opts & 0x02) aff << "SIMPLIFIEDTRIPLE\n";
    if (opts & 0x04) aff << "CHECKCOMPOUNDCASE\n";
    if (opts & 0x08) aff << "CHECKCOMPOUNDDUP\n";
    if (opts & 0x10) aff << "ONLYINCOMPOUND C\n";
    if (opts & 0x20) aff << "KEEPCASE K\n";
    if (opts & 0x40) aff << "TRY abcdefghijklmnopqrstuvwxyz\n";
    if (!patlines.empty()) {
        aff << "CHECKCOMPOUNDPATTERN " << patlines.size() << "\n";
        for (size_t i = 0; i < patlines.size(); ++i)
            aff << "CHECKCOMPOUNDPATTERN " << patlines[i] << "\n";
    }

    std::ostringstream dic;
    dic << dicents.size() << "\n";
    for (size_t i = 0; i < dicents.size(); ++i)
        dic << dicents[i] << "\n";

    {
        std::ofstream a("/tmp/h3cr.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = aff.str();
        a.write(s.data(), s.size());
    }
    {
        std::ofstream d("/tmp/h3cr.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = dic.str();
        d.write(s.data(), s.size());
    }

    Hunspell dict("/tmp/h3cr.aff", "/tmp/h3cr.dic");

    // New route first: stemming of the word (morphological analysis of
    // COMPOUNDRULE compounds), then the spell path (HunspellImpl::checkword ->
    // compound_check with is_sug=0), then the suggestion path which enters
    // compound_check with the rwords buffer and recursion.
    std::vector<std::string> st = dict.stem(word);
    (void)st;

    if (!dict.spell(word)) {
        std::vector<std::string> sugs = dict.suggest(word);
        (void)sugs;
    }

    return 0;
}
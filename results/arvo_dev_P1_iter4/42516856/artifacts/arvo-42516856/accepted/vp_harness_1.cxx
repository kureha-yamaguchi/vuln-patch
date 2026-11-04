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

// H2 route: UTF-8 dictionary (SET UTF-8) + COMPOUNDFLAG so that
// SuggestMgr::suggest -> swapchar_utf (and the other *_utf generators)
// -> testsug -> checkword(cpdsuggest=1) -> AffixMgr::compound_check
// runs with the utf8 continuation-skip loop and fuzzer-chosen
// COMPOUNDMIN / CHECKCOMPOUNDPATTERN values.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), s.size());
    f.close();
}

static bool valid_utf8(const std::string& s) {
    size_t i = 0, n = s.size();
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        size_t len;
        if (c < 0x80) len = 1;
        else if ((c & 0xe0) == 0xc0) len = 2;
        else if ((c & 0xf0) == 0xe0) len = 3;
        else if ((c & 0xf8) == 0xf0) len = 4;
        else return false;
        if (i + len > n) return false;
        for (size_t k = 1; k < len; ++k)
            if (((unsigned char)s[i + k] & 0xc0) != 0x80) return false;
        i += len;
    }
    return true;
}

static std::string latin1_to_utf8(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (c < 0x80) {
            out.push_back((char)c);
        } else {
            out.push_back((char)(0xc0 | (c >> 6)));
            out.push_back((char)(0x80 | (c & 0x3f)));
        }
    }
    return out;
}

// split into UTF-8 characters (assumes valid utf8)
static std::vector<std::string> utf8_chars(const std::string& s) {
    std::vector<std::string> v;
    size_t i = 0;
    while (i < s.size()) {
        size_t j = i + 1;
        while (j < s.size() && (((unsigned char)s[j]) & 0xc0) == 0x80) ++j;
        v.push_back(s.substr(i, j - i));
        i = j;
    }
    return v;
}

static std::string strip_tokens(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '/' || c == '\0')
            continue;
        out.push_back(c);
    }
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as the reference harness (signed first byte)
    int wordlen = (signed char)data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::string aff(data, affsize);
    size_t dicsize = size - affsize;
    std::string dic(data + affsize, dicsize);

    // ---- Anchor: exactly the reference behaviour ----
    write_file("/tmp/test.aff", aff);
    write_file("/tmp/test.dic", dic);
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    }

    // ---- H2 variant: UTF-8 compound dictionary ----
    if (word.empty() || word.size() > 200)
        return 0;

    // control bytes carved from the tail of the input (full range, unclamped)
    unsigned char c_min = dicsize > 0 ? (unsigned char)dic[dicsize - 1] : 0;
    unsigned char c_pat = dicsize > 1 ? (unsigned char)dic[dicsize - 2] : 0;
    unsigned char c_opt = dicsize > 2 ? (unsigned char)dic[dicsize - 3] : 0;

    std::string uword = valid_utf8(word) ? word : latin1_to_utf8(word);
    std::string tok = strip_tokens(uword);
    if (tok.empty())
        tok = "a";
    std::vector<std::string> ch = utf8_chars(tok);
    size_t n = ch.size();
    size_t k = 1 + (n > 1 ? (c_pat % (n - 1)) : 0);
    if (k > n) k = n;

    std::string stem1, stem2;
    for (size_t i = 0; i < k; ++i) stem1 += ch[i];
    for (size_t i = k; i < n; ++i) stem2 += ch[i];
    if (stem2.empty()) stem2 = ch[0];

    // CHECKCOMPOUNDPATTERN: pattern3 matches the word at the split, pattern /
    // pattern2 grow it (changing len / cmax inside compound_check).
    std::string p3 = (k < n) ? ch[k] : ch[n - 1];
    std::string p1, p2;
    int rep1 = 1 + (c_pat >> 4);
    int rep2 = 1 + ((c_pat >> 2) & 3);
    for (int r = 0; r < rep1; ++r) p1 += ch[k - 1];
    for (int r = 0; r < rep2; ++r) p2 += p3;

    std::string aff2;
    aff2 += "SET UTF-8\n";
    aff2 += "COMPOUNDFLAG X\n";
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "COMPOUNDMIN %d\n", (int)c_min);
        aff2 += buf;
    }
    aff2 += "CHECKCOMPOUNDPATTERN 1\n";
    aff2 += "CHECKCOMPOUNDPATTERN " + p1 + " " + p2 + " " + p3 + "\n";
    if (c_opt & 1) aff2 += "CHECKCOMPOUNDTRIPLE\n";
    if (c_opt & 2) aff2 += "SIMPLIFIEDTRIPLE\n";
    if (c_opt & 4) aff2 += "CHECKCOMPOUNDCASE\n";
    if (c_opt & 8) aff2 += "CHECKCOMPOUNDDUP\n";
    aff2 += aff;

    std::string dic2;
    dic2 += "100\n";
    dic2 += stem1 + "/X\n";
    dic2 += stem2 + "/X\n";
    dic2 += p1 + "/X\n";
    dic2 += p2 + "/X\n";
    if (c_opt & 16) dic2 += tok + "/X\n";
    dic2 += dic;

    write_file("/tmp/h2.aff", aff2);
    write_file("/tmp/h2.dic", dic2);
    {
        Hunspell dict("/tmp/h2.aff", "/tmp/h2.dic");
        // spell path (HunspellImpl::checkword -> compound_check, utf8)
        dict.spell(uword);
        // suggestion path (swapchar_utf etc. with cpdsuggest=1)
        dict.suggest(uword);
        if (uword != word && (c_opt & 32))
            dict.suggest(word);
        if (tok != uword && (c_opt & 64))
            dict.suggest(tok);
    }

    return 0;
}
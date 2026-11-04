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

static void write_file(const char* path, const char* p, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(p, n);
    f.close();
}

// make a token usable inside an aff/dic line (no whitespace, no slash, no NUL)
static std::string tok(const std::string& src, size_t off, size_t n) {
    std::string out;
    for (size_t k = 0; k < n; ++k) {
        char c = (off + k < src.size()) ? src[off + k] : 'a';
        unsigned char uc = (unsigned char)c;
        if (uc <= 0x20 || c == '/' || c == '#' || uc == 0x7f)
            c = (char)('a' + (uc % 26));
        out.push_back(c);
    }
    if (out.empty())
        out = "a";
    return out;
}

static void spell_variants(Hunspell& dict, const std::string& word) {
    int info = 0;
    std::string root;
    dict.spell(word, &info, &root);

    // ALLCAP / INITCAP path of HunspellImpl::spell -> checkword on lowered forms
    std::string up(word);
    for (size_t k = 0; k < up.size(); ++k)
        if (up[k] >= 'a' && up[k] <= 'z')
            up[k] = (char)(up[k] - 'a' + 'A');
    if (up != word)
        dict.spell(up);

    // abbreviation path: trailing dot
    std::string dotted(word);
    dotted.push_back('.');
    dict.spell(dotted);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as the reference harness (char is signed there)
    int wordlen = (signed char)data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // H1: spell path -> HunspellImpl::checkword -> AffixMgr::compound_check
    spell_variants(dict, word);

    // generate(): another public entry that runs analysis over the same word
    if (!word.empty() && word.size() < 64)
        dict.generate(word, word);

    // Built 8-bit compound container: fuzzer owns COMPOUNDMIN and the
    // CHECKCOMPOUNDPATTERN pieces (carved from the word bytes).
    if (word.size() >= 4) {
        int cpdmin = (signed char)word[0];
        size_t la = 1 + ((unsigned char)word[1] % 4);
        size_t lb = 1 + ((unsigned char)word[2] % 4);
        size_t lc = 1 + ((unsigned char)word[3] % 6);
        size_t off = 4;
        std::string pa = tok(word, off, la); off += la;
        std::string pb = tok(word, off, lb); off += lb;
        std::string pc = tok(word, off, lc); off += lc;
        std::string s1 = tok(word, off, 1 + ((unsigned char)word[1] >> 4) % 4);
        std::string s2 = tok(word, off + 2, 1 + ((unsigned char)word[2] >> 4) % 4);

        std::string aff;
        aff += "SET ISO8859-1\n";
        aff += "COMPOUNDFLAG Y\n";
        aff += "COMPOUNDMIN " + std::to_string(cpdmin) + "\n";
        if (word[3] & 0x10) aff += "CHECKCOMPOUNDTRIPLE\n";
        if (word[3] & 0x20) aff += "SIMPLIFIEDTRIPLE\n";
        if (word[3] & 0x40) aff += "CHECKCOMPOUNDCASE\n";
        if (word[3] & 0x80) aff += "CHECKCOMPOUNDDUP\n";
        aff += "CHECKCOMPOUNDPATTERN 2\n";
        aff += "CHECKCOMPOUNDPATTERN " + pa + " " + pb + " " + pc + "\n";
        aff += "CHECKCOMPOUNDPATTERN " + pb + " " + pa + " " + pa + pc + "\n";

        std::string dic;
        dic += "4\n";
        dic += s1 + pa + "/Y\n";
        dic += pb + s2 + "/Y\n";
        dic += s1 + "/Y\n";
        dic += s2 + "/Y\n";

        write_file("/tmp/h1cpd.aff", aff.data(), aff.size());
        write_file("/tmp/h1cpd.dic", dic.data(), dic.size());
        {
            Hunspell cdict("/tmp/h1cpd.aff", "/tmp/h1cpd.dic");
            spell_variants(cdict, word);
            std::string joined = s1 + pa + pb + s2;
            cdict.spell(joined);
            std::string replaced = s1 + pc + s2;
            cdict.spell(replaced);
            std::string shortw = pc;
            cdict.spell(shortw);
            std::string tail = word.substr(off < word.size() ? off : word.size());
            if (!tail.empty())
                cdict.spell(tail);
        }
    }

    // anchor: same as the reference harness
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
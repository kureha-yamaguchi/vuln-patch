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

// H5 route: ICONV input conversion + capitalised / abbreviated input driving
// HunspellImpl::suggest_internal -> SuggestMgr::suggest (NOCAP abbv, INITCAP,
// HUHCAP branches) -> generators -> SuggestMgr::checkword(cpdsuggest=1)
// -> AffixMgr::compound_check, on words whose length was changed by ICONV
// and by lowercasing.

static void write_file(const char* path, const char* p, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(p, n);
    f.close();
}

static char sanitize(char c, char fallback) {
    unsigned char u = (unsigned char)c;
    if (u == 0 || u == ' ' || u == '\t' || u == '\n' || u == '\r' || u == '\f' || u == '\v')
        return fallback;
    return c;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as the reference harness: first byte (signed char) is the word length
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
    std::string aff(data, affsize);
    std::string dic(data + affsize, dicsize);

    // ---- Variant: ICONV-augmented aff, fuzz-controlled conversion pairs ----
    // Only add ICONV when the aff does not define its own table (a duplicate
    // table would make the aff parse fail).
    if (!word.empty() && aff.find("ICONV") == std::string::npos) {
        char c = sanitize(word[0], 'x');
        char d = sanitize(word[word.size() - 1], 'y');
        std::string aff2(aff);
        if (!aff2.empty() && aff2[aff2.size() - 1] != '\n')
            aff2.push_back('\n');
        aff2 += "ICONV 2\n";
        // growing pair: c -> c d c
        aff2 += "ICONV ";
        aff2.push_back(c);
        aff2.push_back(' ');
        aff2.push_back(c);
        aff2.push_back(d);
        aff2.push_back(c);
        aff2 += "\n";
        // shrinking pair: d d -> d
        aff2 += "ICONV ";
        aff2.push_back(d);
        aff2.push_back(d);
        aff2.push_back(' ');
        aff2.push_back(d);
        aff2 += "\n";

        write_file("/tmp/test_iconv.aff", aff2.data(), aff2.size());
        write_file("/tmp/test_iconv.dic", dic.data(), dic.size());

        Hunspell vdict("/tmp/test_iconv.aff", "/tmp/test_iconv.dic");

        // New public route: explicit input conversion through the ICONV table.
        std::string conv;
        bool did_conv = vdict.input_conv(word, conv);
        const std::string& base = did_conv ? conv : word;

        if (!vdict.spell(word)) {
            vdict.suggest(word);

            // capitalised variant (INITCAP / HUHCAP branches)
            std::string cap(word);
            if (!cap.empty() && cap[0] >= 'a' && cap[0] <= 'z')
                cap[0] = (char)(cap[0] - 'a' + 'A');
            if (cap != word && !vdict.spell(cap))
                vdict.suggest(cap);

            // abbreviation variant (NOCAP abbv path suggests scw + '.')
            if (word.size() + 1 < 200) {
                std::string dotted(word);
                dotted.push_back('.');
                if (!vdict.spell(dotted))
                    vdict.suggest(dotted);
            }
        }
        if (did_conv && base != word && !vdict.spell(base))
            vdict.suggest(base);
    }

    // ---- Anchor: the reference harness path, unchanged bytes mapping ----
    write_file("/tmp/test.word", word.data(), word.size());
    write_file("/tmp/test.aff", aff.data(), aff.size());
    write_file("/tmp/test.dic", dic.data(), dic.size());

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    std::string conv0;
    (void)dict.input_conv(word, conv0);

    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
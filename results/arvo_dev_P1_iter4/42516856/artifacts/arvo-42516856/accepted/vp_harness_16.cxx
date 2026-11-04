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

// H6 route: KEEPCASE / FORBIDDENWORD post-filter of HunspellImpl::suggest.
// For INITCAP / ALLCAP input, every suggestion (and its lowercased /
// initcapped variant) is re-checked with spell() -> HunspellImpl::checkword
// -> AffixMgr::compound_check on strings derived from suggestions, which can
// be shorter than the original word while cpdmin / CHECKCOMPOUNDPATTERN from
// the fuzzed aff still drive cmin/cmax.

static void write_file(const char* path, const std::string& a, const char* b, size_t blen) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (!a.empty())
        f.write(a.data(), a.size());
    if (blen)
        f.write(b, blen);
    f.close();
}

static std::string ascii_upper(const std::string& s) {
    std::string r(s);
    for (size_t i = 0; i < r.size(); ++i) {
        unsigned char c = (unsigned char)r[i];
        if (c >= 'a' && c <= 'z')
            r[i] = (char)(c - 'a' + 'A');
    }
    return r;
}

static std::string ascii_initcap(const std::string& s) {
    std::string r(s);
    for (size_t i = 0; i < r.size(); ++i) {
        unsigned char c = (unsigned char)r[i];
        if (c >= 'A' && c <= 'Z')
            r[i] = (char)(c - 'A' + 'a');
    }
    if (!r.empty()) {
        unsigned char c = (unsigned char)r[0];
        if (c >= 'a' && c <= 'z')
            r[0] = (char)(c - 'a' + 'A');
    }
    return r;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as the reference harness: first byte = word length
    size_t wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if (wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affp = data;
    const char* dicp = data + affsize;

    // ---- New route first: forced KEEPCASE/FORBIDDENWORD + compound dialect ----
    {
        // Header makes get_keepcase()/get_forbiddenword() and get_compound()
        // true so the capitalised-suggestion filter loop runs and re-enters
        // compound_check via spell(). The fuzzer still owns everything after.
        static const std::string hdr =
            "FORBIDDENWORD !\n"
            "KEEPCASE K\n"
            "COMPOUNDFLAG C\n";
        write_file("/tmp/h6.aff", hdr, affp, affsize);
        write_file("/tmp/h6.dic", std::string(), dicp, dicsize);

        Hunspell dict2("/tmp/h6.aff", "/tmp/h6.dic");

        if (!word.empty()) {
            std::string up = ascii_upper(word);
            std::string ic = ascii_initcap(word);

            // suffix-suggestion entry point on the same parsed state
            std::vector<std::string> ss = dict2.suffix_suggest(word);
            (void)ss;

            // ALLCAP: spell (checkword -> compound_check, is_sug=0), then the
            // suggest post-filter loop.
            int info = 0;
            std::string root;
            if (!dict2.spell(up, &info, &root)) {
                std::vector<std::string> s1 = dict2.suggest(up);
                // re-check each surviving suggestion (repeated spell path)
                for (size_t j = 0; j < s1.size() && j < 4; ++j)
                    dict2.spell(s1[j]);
            }
            // INITCAP variant
            if (ic != up && !dict2.spell(ic)) {
                std::vector<std::string> s2 = dict2.suggest(ic);
                (void)s2;
            }
        }
    }

    // ---- Anchor: same as the reference harness ----
    write_file("/tmp/test.aff", std::string(), affp, affsize);
    write_file("/tmp/test.dic", std::string(), dicp, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
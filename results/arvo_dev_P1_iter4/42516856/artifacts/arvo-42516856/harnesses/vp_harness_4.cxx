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

// H4: reach AffixMgr::compound_check through the other suggestion generators
// in SuggestMgr::suggest: replchars (REP), mapchars (MAP), badcharkey (KEY),
// forgotchar/badchar (TRY), extrachar, longswapchar, movechar. These build
// candidates of different lengths (+1 / -1 / REP-length changes) and send
// them through testsug -> checkword(cpdsuggest=1) -> compound_check, where
// COMPOUNDMIN and CHECKCOMPOUNDPATTERN steer cmin/cmax/len.
// The aff is built here in an 8-bit dialect; the fuzzer owns the table
// contents, COMPOUNDMIN, the compound options, the dic and the word.

namespace {

struct Reader {
    const uint8_t* d;
    size_t n;
    size_t p;
    uint8_t u8() { return p < n ? d[p++] : 0; }
    bool more() const { return p < n; }
};

// Map a byte to something that survives the aff/dic tokenizer
// (no whitespace, no flag separator). Keeps 8-bit high chars.
char tokc(uint8_t c) {
    if (c <= 0x20 || c == '/' || c == 0x7f)
        return (char)('a' + (c % 26));
    return (char)c;
}

std::string tokstr(Reader& r, size_t maxlen, bool allow_empty) {
    size_t l = r.u8() % (maxlen + 1);
    std::string s;
    for (size_t i = 0; i < l && r.more(); ++i)
        s.push_back(tokc(r.u8()));
    if (s.empty() && !allow_empty)
        s = "a";
    return s;
}

bool write_file(const std::string& path, const std::string& content) {
    std::ofstream f(path.c_str(), std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (!f)
        return false;
    f.write(content.data(), content.size());
    f.close();
    return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8)
        return 0;

    static std::string affpath, dicpath;
    if (affpath.empty()) {
        char buf[64];
        snprintf(buf, sizeof(buf), "/tmp/h4fuzz_%d.aff", (int)getpid());
        affpath = buf;
        snprintf(buf, sizeof(buf), "/tmp/h4fuzz_%d.dic", (int)getpid());
        dicpath = buf;
    }

    Reader r{data, size, 0};

    // Controlling fields.
    uint8_t cpdmin_raw = r.u8();   // COMPOUNDMIN, full byte range
    uint8_t opts = r.u8();         // compound option bits
    uint8_t counts = r.u8();       // table counts

    // The word passed to suggest/spell.
    std::string word = tokstr(r, 40, false);

    std::ostringstream aff;
    aff << "SET ISO8859-1\n";
    aff << "TRY " << tokstr(r, 24, false) << "\n";
    aff << "COMPOUNDFLAG X\n";
    {
        int cpdmin = cpdmin_raw;
        if (opts & 0x80)
            cpdmin = -cpdmin;
        aff << "COMPOUNDMIN " << cpdmin << "\n";
    }
    if (opts & 0x01) aff << "CHECKCOMPOUNDTRIPLE\n";
    if (opts & 0x02) aff << "SIMPLIFIEDTRIPLE\n";
    if (opts & 0x04) aff << "CHECKCOMPOUNDCASE\n";
    if (opts & 0x08) aff << "CHECKCOMPOUNDDUP\n";
    if (opts & 0x10) aff << "CHECKCOMPOUNDREP\n";
    if (opts & 0x20) {
        aff << "COMPOUNDBEGIN B\n";
        aff << "COMPOUNDEND E\n";
    }
    if (opts & 0x40) aff << "COMPOUNDMIDDLE X\n";

    // CHECKCOMPOUNDPATTERN entries: they grow len/st and reset cmax.
    int npat = counts & 0x03;
    if (npat > 0) {
        aff << "CHECKCOMPOUNDPATTERN " << npat << "\n";
        for (int i = 0; i < npat; ++i) {
            std::string p1 = tokstr(r, 6, false);
            std::string p2 = tokstr(r, 6, false);
            std::string p3 = tokstr(r, 6, true);
            aff << "CHECKCOMPOUNDPATTERN " << p1 << " " << p2;
            if (!p3.empty())
                aff << " " << p3;
            aff << "\n";
        }
    }

    // REP table: replchars builds candidates of arbitrary length.
    int nrep = 1 + ((counts >> 2) & 0x03);
    aff << "REP " << nrep << "\n";
    for (int i = 0; i < nrep; ++i) {
        std::string from = tokstr(r, 6, false);
        std::string to = tokstr(r, 6, false);
        aff << "REP " << from << " " << to << "\n";
    }

    // MAP table: mapchars.
    int nmap = 1 + ((counts >> 4) & 0x01);
    aff << "MAP " << nmap << "\n";
    for (int i = 0; i < nmap; ++i)
        aff << "MAP " << tokstr(r, 8, false) << "\n";

    // KEY: badcharkey.
    if (counts & 0x20)
        aff << "KEY " << tokstr(r, 16, false) << "\n";

    // Dictionary: entries carrying the compound flags so first/second-word
    // lookups in compound_check succeed.
    static const char* const kFlags[] = {"X", "X", "XB", "XE", "BE", "B", "E", ""};
    std::vector<std::string> entries;
    while (r.more() && entries.size() < 24) {
        uint8_t hdr = r.u8();
        size_t l = 1 + (hdr & 0x0f);
        std::string w;
        for (size_t i = 0; i < l && r.more(); ++i)
            w.push_back(tokc(r.u8()));
        if (w.empty())
            break;
        const char* fl = kFlags[(hdr >> 4) & 0x07];
        if (*fl) {
            w.push_back('/');
            w += fl;
        }
        entries.push_back(w);
    }
    if (entries.empty())
        entries.push_back("a/X");

    std::ostringstream dic;
    dic << entries.size() << "\n";
    for (size_t i = 0; i < entries.size(); ++i)
        dic << entries[i] << "\n";

    if (!write_file(affpath, aff.str()) || !write_file(dicpath, dic.str()))
        return 0;

    Hunspell dict(affpath.c_str(), dicpath.c_str());

    // Drive the suggestion generators (REP/MAP/KEY/TRY driven candidates)
    // into SuggestMgr::checkword -> compound_check.
    if (!dict.spell(word)) {
        std::vector<std::string> sugs = dict.suggest(word);
        (void)sugs;
    }

    return 0;
}
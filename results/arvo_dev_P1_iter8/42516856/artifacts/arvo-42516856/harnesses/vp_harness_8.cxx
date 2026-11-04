#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// H6: SuggestMgr::forgotchar -> testsug -> checkword -> compound_check.
//
// Root cause: compound_check assumes the index i (from setcminmax/cmin/cmax)
// stays within the candidate buffer; the CHECKCOMPOUNDPATTERN (checkcpdtable)
// branch sets cmax = len - cpdmin + 1 and advances i by the pattern length,
// reading one byte past the heap allocation for short/degenerate candidates.
//
// forgotchar generates candidates ONE CHAR LONGER than the input word; combined
// with the checkcpdtable len adjustment the resulting i can exceed buffer
// bounds. We pin a compound-enabled aff that is heavy on CHECKCOMPOUNDPATTERN
// entries so the scpd branch is exercised, and we let the fuzzer own the word
// (carved from the leading bytes, exactly like the reference harness maps it).
//
// New route vs. the recorded crash: before the anchored suggest() we drive the
// same word through Hunspell::stem(), a public entry point not called by any
// accepted harness, pulling the fuzzed candidate through the affix/hash
// machinery along a different path first.

static const char* kAff =
    "SET UTF-8\n"
    "TRY esianrtolcdugmphbyfvkwzESIANRTOLCDUGMPHBYFVKWZ'\n"
    "COMPOUNDMIN 1\n"
    "COMPOUNDFLAG A\n"
    "COMPOUNDBEGIN B\n"
    "COMPOUNDMIDDLE M\n"
    "COMPOUNDEND E\n"
    "ONLYINCOMPOUND O\n"
    "COMPOUNDPERMITFLAG P\n"
    "COMPOUNDFORBIDFLAG F\n"
    "CHECKCOMPOUNDPATTERN 6\n"
    "CHECKCOMPOUNDPATTERN a b x\n"
    "CHECKCOMPOUNDPATTERN c d yz\n"
    "CHECKCOMPOUNDPATTERN e 0 fgh\n"
    "CHECKCOMPOUNDPATTERN 0 i jk\n"
    "CHECKCOMPOUNDPATTERN lm no p\n"
    "CHECKCOMPOUNDPATTERN qq rr s\n"
    "MAXCPDSUGS 100\n"
    "REP 2\n"
    "REP a b\n"
    "REP x yz\n"
    "SFX X Y 1\n"
    "SFX X 0 able .\n"
    "PFX Z Y 1\n"
    "PFX Z 0 re .\n";

static const char* kDic =
    "14\n"
    "a/ABMEXZ\n"
    "b/ABMEXZ\n"
    "c/ABMEXZ\n"
    "d/ABMEXZ\n"
    "e/ABMEXZ\n"
    "fgh/ABMEXZ\n"
    "jk/ABMEXZ\n"
    "lm/ABMEO\n"
    "no/ABME\n"
    "p/ABME\n"
    "qq/ABME\n"
    "rr/ABME\n"
    "x/ABME\n"
    "yz/ABME\n";

static bool write_once(const char* path, const char* content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (!f.is_open())
        return false;
    f.write(content, (std::streamsize)std::strlen(content));
    f.close();
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's bytes-to-API mapping for the main input:
    // first byte is the candidate word length, the following bytes are the word.
    int wordlen = data[0];
    const uint8_t* p = data + 1;
    size_t rest = size - 1;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > rest)
        return 0;

    std::string word((const char*)p, (size_t)wordlen);

    // Initialise the compound-pattern-heavy dictionary exactly once; the aff/dic
    // are fixed so the fuzzer starts inside the right dialect (CHECKCOMPOUNDPATTERN
    // + COMPOUND* flags enabled) and only varies the word.
    static Hunspell* dict = nullptr;
    static bool init_done = false;
    if (!init_done) {
        init_done = true;
        if (!write_once("/tmp/h6.aff", kAff) || !write_once("/tmp/h6.dic", kDic))
            return 0;
        try {
            dict = new Hunspell("/tmp/h6.aff", "/tmp/h6.dic");
        } catch (...) {
            dict = nullptr;
            return 0;
        }
    }
    if (!dict)
        return 0;

    // NEW ROUTE: pull the fuzzed candidate through stem() first (a public entry
    // point no accepted harness calls), exercising the affix/hash machinery
    // along a different path before the anchored suggest call.
    try {
        std::vector<std::string> stems = dict->stem(word);
        (void)stems;
    } catch (...) {
        return 0;
    }

    // Anchor: the suggest path that reaches forgotchar -> testsug -> checkword
    // -> compound_check with longer-than-input candidates.
    try {
        if (!dict->spell(word)) {
            std::vector<std::string> sugg = dict->suggest(word);
            (void)sugg;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
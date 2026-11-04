#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Build a compound-enabled aff that forces the cpdsuggest (twowords) cycle:
// - CPDMIN 1 so short fragments are accepted
// - COMPOUNDFLAG / COMPOUNDBEGIN / COMPOUNDLAST / COMPOUNDMIDDLE / COMPOUNDPERMITFLAG
// - CHECKCOMPOUNDPATTERN entries (the branch that advances i past the buffer)
static const char* kAff =
    "SET UTF-8\n"
    "TRY esianrtolcdugmphbyfvkwzESIANRTOLCDUGMPHBYFVKWZ\n"
    "COMPOUNDMIN 1\n"
    "COMPOUNDFLAG A\n"
    "COMPOUNDBEGIN B\n"
    "COMPOUNDLAST C\n"
    "COMPOUNDMIDDLE D\n"
    "COMPOUNDPERMITFLAG P\n"
    "ONLYMAXDIFF\n"
    "MAXCPDSUGS 100\n"
    "CHECKCOMPOUNDPATTERN 3\n"
    "CHECKCOMPOUNDPATTERN a b x\n"
    "CHECKCOMPOUNDPATTERN - -\n"
    "CHECKCOMPOUNDPATTERN y z\n"
    "REP 2\n"
    "REP a bb\n"
    "REP cc d\n"
    "SFX X Y 1\n"
    "SFX X 0 s .\n";

// Dic: short stems carrying the compound flags, so compound_check finds
// candidate first/last words and walks into the checkcompoundpattern branch.
static const char* kDic =
    "8\n"
    "a/ABCDP\n"
    "b/ABCDP\n"
    "x/ABCDP\n"
    "y/ABCDP\n"
    "z/ABCDP\n"
    "ab/ABCDP\n"
    "-/ABCDP\n"
    "word/AX\n";

static bool write_file(const char* path, const char* content, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (!f.is_open())
        return false;
    f.write(content, (std::streamsize)len);
    f.close();
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's mapping: first byte = word length,
    // remainder = word payload, so the recorded PoC stays a valid seed.
    int wordlen = (int)data[0];
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0)
        wordlen = -wordlen;
    if ((size_t)wordlen > rem)
        wordlen = (int)rem;

    std::string word((const char*)p, (size_t)wordlen);

    // Initialise the dictionary once; the aff/dic are fixed scaffold so the
    // fuzzer starts inside the compound dialect and mutates the word.
    static bool inited = false;
    static bool ok = false;
    if (!inited) {
        inited = true;
        bool w1 = write_file("/tmp/h7.aff", kAff, std::strlen(kAff));
        bool w2 = write_file("/tmp/h7.dic", kDic, std::strlen(kDic));
        ok = w1 && w2;
    }
    if (!ok)
        return 0;

    try {
        // Fresh Hunspell per input keeps state clean; dict files are stable.
        Hunspell dict("/tmp/h7.aff", "/tmp/h7.dic");

        if (word.empty())
            return 0;

        // NEW ROUTE: drive the same fuzzed word through analyze() first.
        // analyze is a public entry point not used to drive this region by the
        // accepted set here; it exercises the affix/compound analysis machinery
        // over the candidate before we reach the anchored suggest() call, so on
        // the fixed build the fuzzer can explore this path.
        std::vector<std::string> ana = dict.analyze(word);
        (void)ana;

        std::vector<std::string> stems = dict.stem(word);
        (void)stems;

        // ANCHOR: spell then suggest, the recorded-crash route into
        // SuggestMgr::suggest -> (cpdsuggest cycle) -> twowords ->
        // checkword -> compound_check. Fuzzer owns the word.
        if (!dict.spell(word)) {
            std::vector<std::string> sug = dict.suggest(word);
            (void)sug;
        }

        // Re-entrant use: feed a split of the word back through suggest so the
        // twowords fragment shapes are explored directly as whole words too.
        if (word.size() >= 2) {
            std::string half = word.substr(0, word.size() / 2);
            if (!half.empty() && !dict.spell(half)) {
                std::vector<std::string> sug2 = dict.suggest(half);
                (void)sug2;
            }
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
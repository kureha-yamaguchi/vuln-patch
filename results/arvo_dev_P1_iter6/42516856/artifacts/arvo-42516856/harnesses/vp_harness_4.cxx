#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// H3: drive SuggestMgr::longswapchar -> testsug -> checkword(cpdsuggest=1)
//     -> AffixMgr::compound_check.
//
// Root cause: compound_check assumes the split index i (and i+1, i-1) stays
// inside `word`. CHECKCOMPOUNDPATTERN replacement grows st / recomputes
// cmin/cmax, and the triple-letter / pattern3 reads index `word` directly.
// longswapchar feeds same-length candidates into that path. If only the
// swapchar path was guarded, the longswapchar candidates still read past end.
//
// We synthesise a compound-enabling .aff (fixed scaffold) whose COMPOUNDMIN
// value and CHECKCOMPOUNDPATTERN lengths are carved from the fuzz bytes and
// handed to the library unclamped, so the parsed settings drive cmin/cmax and
// pattern3.size() out of agreement with the candidate length.
//
// We keep the reference harness's bytes-to-API mapping for the WORD (first
// byte = word length, rest splits into aff/dic payload is replaced by our own
// container so the fuzzer starts inside the compound dialect). The word still
// flows to suggest() exactly as the PoC expects. Before suggest(), we also
// drive the same word through stem()/analyze() -- a public entry point not
// exercised by the covered set -- opening a new route into checkword/compound.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), (std::streamsize)s.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // --- carve the word (reference mapping: first byte = length) ---
    unsigned wordlen = data[0];
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        return 0;

    std::string word((const char*)p, wordlen);
    p += wordlen;
    rem -= wordlen;

    // Need a couple of control bytes for compound settings.
    if (rem < 3)
        return 0;

    // Controlling fields handed to the library UNCLAMPED (full range):
    unsigned cpdmin = (unsigned)p[0];      // COMPOUNDMIN
    unsigned patlen = (unsigned)p[1];      // pattern length budget
    unsigned trip   = (unsigned)p[2];      // triple/encoding selector
    p += 3;
    rem -= 3;

    // Remaining bytes feed the stems and pattern tokens so the fuzzer can
    // vary the actual byte content that compound_check indexes.
    std::string extra((const char*)p, rem);

    // Build pattern/pattern2/pattern3 tokens from the word bytes and extra,
    // so their lengths relative to the candidate drive the out-of-bounds index.
    std::string pat  = word.empty() ? std::string("ab") : word.substr(0, (patlen % (word.size() + 1)));
    if (pat.empty()) pat = "a";
    std::string pat2 = extra.empty() ? std::string("xy") : extra.substr(0, (patlen % (extra.size() + 1)) + 0);
    if (pat2.empty()) pat2 = "y";
    std::string pat3 = word.empty() ? std::string("z") : word.substr(0, ((patlen / 2) % (word.size() + 1)));
    if (pat3.empty()) pat3 = "z";

    // Sanitise tokens for a single-line .aff entry (no whitespace/newlines).
    auto clean = [](std::string& s) {
        for (char& c : s) {
            unsigned char u = (unsigned char)c;
            if (u < 0x21 || u == '#') c = 'a';
        }
    };
    clean(pat); clean(pat2); clean(pat3);

    // --- synthesise the compound-enabling .aff container ---
    std::string aff;
    if (trip & 0x01)
        aff += "SET UTF-8\n";          // exercise the utf8 continuation-skip
    else
        aff += "SET ISO8859-1\n";
    aff += "TRY abcdefghijklmnopqrstuvwxyz\n";
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDBEGIN B\n";
    aff += "COMPOUNDEND C\n";
    {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "COMPOUNDMIN %u\n", (cpdmin == 0 ? 1u : cpdmin));
        aff += buf;
    }
    if (trip & 0x02)
        aff += "CHECKCOMPOUNDTRIPLE\n";
    if (trip & 0x04)
        aff += "SIMPLIFIEDTRIPLE\n";
    aff += "CHECKCOMPOUNDPATTERN 1\n";
    aff += "CHECKCOMPOUNDPATTERN " + pat3 + " " + pat + " " + pat2 + "\n";

    // --- synthesise a .dic that carries the compound flags ---
    std::string dic;
    dic += "4\n";
    // stems carrying compound flags so first-part lookup can succeed
    std::string stem1 = word.empty() ? std::string("abc") : word.substr(0, word.size());
    clean(stem1);
    if (stem1.empty()) stem1 = "abc";
    dic += stem1 + "/ABC\n";
    dic += pat  + "/ABC\n";
    dic += pat3 + "/ABC\n";
    std::string stem2 = extra.empty() ? std::string("xyz") : extra.substr(0, extra.size() < 16 ? extra.size() : 16);
    clean(stem2);
    if (stem2.empty()) stem2 = "xyz";
    dic += stem2 + "/ABC\n";

    write_file("/tmp/test.aff", aff);
    write_file("/tmp/test.dic", dic);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    if (word.empty())
        return 0;

    // NEW ROUTE: drive the same word through the morphological entry points
    // (stem / analyze) first -- public APIs not in the covered set -- which
    // reach checkword / compound-flavoured lookups before we hit suggest.
    {
        std::vector<std::string> st = dict.stem(word);
        (void)st;
        std::vector<std::string> an = dict.analyze(word);
        (void)an;
    }

    // ANCHOR: the recorded crash path. swapchar yields nothing for many words,
    // so longswapchar runs in the cpdsuggest==1 pass and feeds same-length
    // candidates into compound_check.
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    return 0;
}
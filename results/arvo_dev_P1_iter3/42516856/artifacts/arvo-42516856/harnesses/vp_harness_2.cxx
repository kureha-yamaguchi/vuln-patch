#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <hunspell/hunspell.hxx>

// H3: drive AffixMgr::cpdcase_check / cpdpat_check / cpdrep_check via the
// compound path. These helpers index word[pos-1]/word[pos] and compare pattern
// lengths at a position computed on the rewritten working copy `st`, without
// bounding against word.size(). We force CHECKCOMPOUNDCASE,
// CHECKCOMPOUNDPATTERN (with differing pattern lengths) and CHECKCOMPOUNDREP
// so these helpers actually run, then throw short compound words at the public
// API along routes (spell / suggest / analyze / stem) that the compound
// helpers get reached from.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char *p = reinterpret_cast<const char *>(data);

    // --- keep the reference harness byte->API mapping for the anchor word ---
    int wordlen = (unsigned char)p[0];
    ++p;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    // Split remainder into aff-tail and dic (as the reference harness does).
    size_t affsize = size / 2;
    std::string aff_tail(p, affsize);
    std::string dic_body(p + affsize, size - affsize);

    // --- build an .aff that forces the compound-helper code paths ---
    // Carve a few controlling knobs explicitly from the fuzz bytes so the
    // fuzzer has the whole range of the fields that decide whether the helpers
    // run and with which pattern lengths.
    unsigned char k0 = (unsigned char)word.size() ? (unsigned char)word[0] : 0;
    unsigned char k1 = aff_tail.size() ? (unsigned char)aff_tail[0] : 0;
    unsigned char k2 = dic_body.size() ? (unsigned char)dic_body[0] : 0;

    int cpdmin = 1 + (k0 % 3);          // COMPOUNDMIN 1..3 -> small cmin/cmax
    int use_utf8 = (k1 & 1);            // SET UTF-8 vs 8-bit (affects skip loop)

    std::ostringstream aff;
    if (use_utf8)
        aff << "SET UTF-8\n";
    else
        aff << "SET ISO8859-1\n";
    aff << "TRY abcABC\n";
    aff << "COMPOUNDMIN " << cpdmin << "\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "COMPOUNDBEGIN B\n";
    aff << "COMPOUNDMIDDLE M\n";
    aff << "COMPOUNDEND E\n";
    aff << "ONLYINCOMPOUND O\n";
    aff << "CHECKCOMPOUNDCASE\n";
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "CHECKCOMPOUNDDUP\n";
    aff << "CHECKCOMPOUNDREP\n";

    // REP table (drives cpdrep_check / replchars). Use differing lengths.
    aff << "REP 3\n";
    aff << "REP a aa\n";          // 1 -> 2 (grows)
    aff << "REP bb c\n";          // 2 -> 1 (shrinks)
    aff << "REP cd e\n";

    // CHECKCOMPOUNDPATTERN with differing pattern lengths so the replacement
    // in compound_check grows `len` and shifts `i`, then cpdpat_check indexes
    // at the shifted position. The third column (pattern3) length differs from
    // pattern+pattern2, which is exactly what rewrites the working copy.
    aff << "CHECKCOMPOUNDPATTERN 3\n";
    aff << "CHECKCOMPOUNDPATTERN a b aa\n";   // pattern3 longer than part
    aff << "CHECKCOMPOUNDPATTERN bb c d\n";
    aff << "CHECKCOMPOUNDPATTERN c dd\n";

    // append the fuzzed aff-tail so mutation can keep exploring aff parsing
    aff << aff_tail;

    // --- build a .dic with short stems carrying compound flags so lookup()
    // succeeds on the first part and deeper compound checks run ---
    std::ostringstream dic;
    dic << "8\n";
    dic << "a/ABME\n";
    dic << "b/ABME\n";
    dic << "c/ABME\n";
    dic << "d/ABME\n";
    dic << "ab/ABME\n";
    dic << "bc/ABME\n";
    dic << "cd/ABME\n";
    // one more derived from the fuzzed dic body if it looks printable
    {
        std::string stem;
        for (size_t i = 0; i < dic_body.size() && stem.size() < 8; ++i) {
            char c = dic_body[i];
            if (c > ' ' && c != '/' && c != '\n' && c != '\r')
                stem.push_back(c);
        }
        if (stem.empty())
            stem = "x";
        dic << stem << "/ABME\n";
    }

    {
        std::ofstream afff("/tmp/test.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = aff.str();
        afff.write(s.data(), s.size());
    }
    {
        std::ofstream dicf("/tmp/test.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = dic.str();
        dicf.write(s.data(), s.size());
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE WORK (runs before the anchored suggest):
    // Drive the fuzzed word through analyze() and stem() -- public entries that
    // no accepted harness exercises into this region. These also walk the
    // compound machinery (morph analysis uses the compound split loop).
    {
        std::vector<std::string> an = dict.analyze(word);
        (void)an;
        std::vector<std::string> st = dict.stem(word);
        (void)st;
    }

    // Also exercise a couple of short, compound-shaped words built from the
    // fuzzed input so cpdcase_check / cpdpat_check / cpdrep_check see edge
    // positions after a pattern rewrite. Keep them 2..5 bytes.
    {
        static const char *probes[] = {"ab", "bc", "cd", "abc", "abcd", "aabb"};
        for (size_t i = 0; i < sizeof(probes) / sizeof(probes[0]); ++i) {
            std::string w = probes[i];
            // perturb with a fuzzed byte so mutation can vary the candidate
            if (!w.empty())
                w[0] = (char)('a' + ((k2 + i) % 4));
            if (!dict.spell(w)) {
                std::vector<std::string> s = dict.suggest(w);
                (void)s;
            }
            std::vector<std::string> a = dict.analyze(w);
            (void)a;
        }
    }

    // ANCHOR: the recorded-PoC path -- spell then suggest on the fuzzed word.
    // This drives compound_check (and its cpd*_check helpers) on a short
    // candidate under the pattern/rep/case tables configured above.
    if (!dict.spell(word)) {
        std::vector<std::string> s = dict.suggest(word);
        (void)s;
    }

    return 0;
}
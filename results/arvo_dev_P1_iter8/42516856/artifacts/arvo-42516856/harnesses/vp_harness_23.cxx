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

// Build a compound-enabled .aff that forces the CHECKCOMPOUNDPATTERN /
// cpdmin branch inside AffixMgr::compound_check. The fuzzer controls the
// pattern bytes (pattern3 / pattern2 / pattern) so cmax = len - cpdmin + 1
// and the advanced index i can walk past the candidate buffer.
static std::string build_aff(const uint8_t* p, size_t n) {
    std::string a;
    a += "SET UTF-8\n";          // non-utf8 dialect is default; keep ascii words
    a += "TRY abcdefghij\n";
    a += "COMPOUNDFLAG A\n";
    a += "COMPOUNDBEGIN B\n";
    a += "COMPOUNDMIDDLE C\n";
    a += "COMPOUNDEND D\n";
    a += "COMPOUNDMIN 1\n";       // small cpdmin pushes cmax to the edge
    a += "MAXCPDSUGS 100\n";

    // Carve up-to-3 short pattern tokens from fuzz bytes for CHECKCOMPOUNDPATTERN.
    // Each entry: pattern3 pattern2 pattern  (3 endings used by the scpd loop).
    auto tok = [&](size_t off, size_t len) -> std::string {
        std::string s;
        for (size_t k = 0; k < len && (off + k) < n; ++k) {
            uint8_t c = p[off + k];
            // keep tokens as printable letters so the aff parser accepts them
            char ch = 'a' + (c % 10);
            s.push_back(ch);
        }
        if (s.empty()) s = "a";
        return s;
    };

    a += "CHECKCOMPOUNDPATTERN 2\n";
    {
        std::string p3 = tok(0, 2);
        std::string p2 = tok(2, 2);
        std::string p1 = tok(4, 2);
        a += "CHECKCOMPOUNDPATTERN " + p3 + " " + p2 + " " + p1 + "\n";
        std::string q3 = tok(6, 3);
        std::string q2 = tok(9, 1);
        a += "CHECKCOMPOUNDPATTERN " + q3 + " " + q2 + "\n";
    }

    // A REP entry too, so the replchars candidate route can diverge lengths.
    a += "REP 1\n";
    a += "REP " + tok(10, 2) + " " + tok(12, 3) + "\n";
    return a;
}

static std::string build_dic(const uint8_t* p, size_t n) {
    // A few compound-flagged stems so lookup() succeeds along the path.
    std::string d;
    d += "6\n";
    d += "ab/ABCD\n";
    d += "cd/ABCD\n";
    d += "ef/ABCD\n";
    d += "gh/ABCD\n";
    d += "a/ABCD\n";
    d += "b/ABCD\n";
    (void)p; (void)n;
    return d;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    // Keep the reference harness's bytes->word mapping: first byte is the
    // word length, the following `wordlen` bytes are the spell/suggest word.
    int wordlen = data[0];
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0) wordlen = 0;
    if ((size_t)wordlen > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), (size_t)wordlen);
    const uint8_t* tail = p + wordlen;
    size_t taillen = rem - wordlen;

    // Compose the dictionary files, splicing fuzz tail bytes into the
    // controlling CHECKCOMPOUNDPATTERN / REP fields.
    std::string affbuf = build_aff(tail, taillen);
    std::string dicbuf = build_dic(tail, taillen);

    {
        std::ofstream aff("/tmp/h3.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(affbuf.data(), (std::streamsize)affbuf.size());
        aff.close();
        std::ofstream dic("/tmp/h3.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(dicbuf.data(), (std::streamsize)dicbuf.size());
        dic.close();
    }

    try {
        Hunspell dict("/tmp/h3.aff", "/tmp/h3.dic");

        // NEW ROUTE FIRST: drive the SPELL path (HunspellImpl::checkword,
        // is_sug=0) which reaches AffixMgr::compound_check through a caller
        // the suggest harnesses never take. Real work before the anchor so
        // the fixed build keeps running here.
        bool ok = false;
        try {
            ok = dict.spell(word);
        } catch (...) {
            return 0;
        }

        // Not-yet-exercised public entry points: analyze and stem also walk
        // the morphological / affix machinery on the same fuzzed word.
        try {
            std::vector<std::string> an = dict.analyze(word);
            (void)an;
        } catch (...) {
            return 0;
        }
        try {
            std::vector<std::string> st = dict.stem(word);
            (void)st;
        } catch (...) {
            return 0;
        }

        // ANCHOR: the original suggest() route into compound_check via the
        // swapchar/longswapchar candidate mutators.
        if (!ok) {
            try {
                std::vector<std::string> sug = dict.suggest(word);
                (void)sug;
            } catch (...) {
                return 0;
            }
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
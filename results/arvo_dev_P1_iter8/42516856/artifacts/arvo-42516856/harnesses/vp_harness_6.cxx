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

// H5: drive extrachar -> testsug -> checkword -> compound_check.
// We build a compound-enabled .aff with CHECKCOMPOUNDPATTERN entries so the
// cmax = len - cpdmin + 1 adjustment is live, and splice fuzz bytes into the
// controlling fields (COMPOUNDMIN value, pattern bytes, dic words) so the
// fuzzer starts inside the right dialect. The word that drives suggest() is
// carved from the fuzz input exactly as the reference harness carves it.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), (std::streamsize)s.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    // --- carve the word exactly like the reference harness ---
    // first byte = word length, then the word bytes, same bytes->API mapping
    // so the recorded PoC remains a valid seed.
    const unsigned char* p = data;
    size_t remaining = size;

    int wordlen = (int)p[0];
    ++p;
    --remaining;
    if ((size_t)wordlen > remaining)
        return 0;

    std::string word((const char*)p, (size_t)wordlen);
    p += wordlen;
    remaining -= wordlen;

    // --- carve a controlling compound-min value from the next byte ---
    // give the fuzzer the whole range: cpdmin small pushes cmax toward the
    // length boundary which is exactly what extrachar's shorter candidates
    // need to violate the st[i]/word.compare(i,...) index assumption.
    int cpdmin = 1;
    if (remaining >= 1) {
        cpdmin = (int)(*p);           // 0..255, deliberately unclamped-ish
        ++p;
        --remaining;
        if (cpdmin < 1) cpdmin = 1;   // library requires >=1 to parse; keep low
        if (cpdmin > 50) cpdmin = cpdmin % 50 + 1;
    }

    // --- splice remaining fuzz bytes into pattern / dic payload fields ---
    // pattern3/pattern bytes for CHECKCOMPOUNDPATTERN, and a couple dic words.
    std::string pat_a, pat_b, dicw1, dicw2;
    {
        size_t q = remaining / 4;
        auto take = [&](std::string& out, size_t n) {
            for (size_t i = 0; i < n && remaining > 0; ++i) {
                unsigned char c = *p++;
                --remaining;
                // keep tokens non-whitespace, non-NUL so the aff/dic parser
                // treats them as single fields
                if (c == 0 || c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '/')
                    c = 'a';
                out.push_back((char)c);
            }
        };
        take(pat_a, q ? q : 1);
        take(pat_b, q ? q : 1);
        take(dicw1, q ? q : 1);
        take(dicw2, remaining);
        if (pat_a.empty()) pat_a = "ab";
        if (pat_b.empty()) pat_b = "cd";
        if (dicw1.empty()) dicw1 = "foo";
        if (dicw2.empty()) dicw2 = "bar";
    }

    // --- build the compound-enabled .aff ---
    // COMPOUNDFLAG + COMPOUNDMIN + CHECKCOMPOUNDPATTERN activates the exact
    // branch (cmax = len - cpdmin + 1; st.replace(i,...); i += ...) that the
    // crash report blames. extrachar() feeds shorter candidates through it.
    std::ostringstream aff;
    aff << "SET UTF-8\n";
    aff << "TRY abcdefghijklmnopqrstuvwxyz\n";
    aff << "COMPOUNDMIN " << cpdmin << "\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "COMPOUNDBEGIN B\n";
    aff << "COMPOUNDEND C\n";
    aff << "ONLYMAXDIFF\n";
    aff << "MAXCPDSUGS 100\n";
    aff << "CHECKCOMPOUNDPATTERN 2\n";
    aff << "CHECKCOMPOUNDPATTERN " << pat_a << " " << pat_b << "\n";
    aff << "CHECKCOMPOUNDPATTERN " << pat_b << " " << pat_a << " " << pat_a << "\n";

    std::ostringstream dic;
    dic << "6\n";
    dic << dicw1 << "/A\n";
    dic << dicw2 << "/BC\n";
    dic << pat_a << "/A\n";
    dic << pat_b << "/A\n";
    dic << "a/A\n";
    dic << "ab/ABC\n";

    write_file("/tmp/test_h5.aff", aff.str());
    write_file("/tmp/test_h5.dic", dic.str());

    try {
        Hunspell dict("/tmp/test_h5.aff", "/tmp/test_h5.dic");

        // NEW ROUTE WORK before the anchored call: drive the same word through
        // public entry points the accepted set's compound_check harnesses do
        // not exercise on this dialect. On the fixed build these run fully and
        // let the fuzzer explore from here; they also populate hash lookups
        // that feed compound_check candidate checks.
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;
        std::vector<std::string> anl = dict.analyze(word);
        (void)anl;

        // ANCHOR: suggest() drives SuggestMgr::suggest, whose extrachar()
        // mutator generates candidates one char shorter than `word`; those
        // flow testsug->checkword(cpdsuggest=1)->compound_check where the
        // CHECKCOMPOUNDPATTERN cmax adjustment can push i past the buffer.
        if (!dict.spell(word)) {
            std::vector<std::string> sug = dict.suggest(word);
            (void)sug;
        }

        // Re-entrant use with an explicitly one-shorter word: hits extrachar's
        // candidate-length regime directly and re-drives compound_check with a
        // degenerate short candidate (same assumption, different length).
        if (word.size() >= 2) {
            std::string shorter = word.substr(0, word.size() - 1);
            if (!dict.spell(shorter)) {
                std::vector<std::string> sug2 = dict.suggest(shorter);
                (void)sug2;
            }
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
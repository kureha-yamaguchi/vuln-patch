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

// Build an .aff that forces the compound-check path through twowords:
//   - COMPOUNDFLAG so get_compound() is true and compound_check is called
//   - low COMPOUNDMIN so cmin/cmax are driven small vs word size
//   - CHECKCOMPOUNDPATTERN entries whose pattern3/replacement sizes make
//     the in-loop index i drift relative to word.size()
//   - CHECKCOMPOUNDTRIPLE / SIMPLIFIEDTRIPLE to enable word[i-1/i/i+1] reads
// The fuzzer owns the word (its length relative to COMPOUNDMIN) and the
// trailing bytes that become extra .aff/.dic content.
static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), (std::streamsize)s.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // 1) carve inputs from (data, size): keep the reference mapping for the word.
    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    size_t rem = size - 1;
    if ((size_t)wordlen > rem)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    rem -= wordlen;

    // Pick a COMPOUNDMIN from the next byte so the fuzzer can push cmin/cmax
    // below the (sub)word length; give it the whole small range.
    int cpdmin = 1;
    if (rem > 0) {
        cpdmin = (static_cast<unsigned char>(*p) % 8) + 1; // 1..8
        ++p;
        --rem;
    }

    // The remaining bytes become extra, fuzzer-controlled affix/dic content
    // spliced AFTER a fixed header that takes the compound branch.
    std::string tail(p, rem);
    size_t half = tail.size() / 2;
    std::string aff_tail = tail.substr(0, half);
    std::string dic_tail = tail.substr(half);

    // Fixed header that lands us in the right dialect.
    std::ostringstream aff;
    aff << "SET ISO8859-1\n";
    aff << "TRY esianrtolcdugmphbyfvkwzESIANRTOLCDUGMPHBYFVKWZ'.\n";
    aff << "COMPOUNDMIN " << cpdmin << "\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "COMPOUNDBEGIN B\n";
    aff << "COMPOUNDEND C\n";
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "SIMPLIFIEDTRIPLE\n";
    aff << "CHECKCOMPOUNDPATTERN 2\n";
    aff << "CHECKCOMPOUNDPATTERN aa bb cccc\n";   // replacement longer than pattern3 grows st
    aff << "CHECKCOMPOUNDPATTERN x yzw q\n";
    // Splice fuzzer-controlled extra aff lines (may add more patterns, flags).
    aff << aff_tail << "\n";

    std::ostringstream dic;
    dic << "8\n";
    dic << "foo/A\n";
    dic << "bar/A\n";
    dic << "ba/BC\n";
    dic << "aa/A\n";
    dic << "bb/A\n";
    dic << "cc/A\n";
    dic << "ab/ABC\n";
    dic << "x/A\n";
    dic << dic_tail << "\n";

    write_file("/tmp/test.aff", aff.str());
    write_file("/tmp/test.dic", dic.str());

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Ensure the stems carrying compound flags are present so the
    // first-part lookup succeeds and twowords can split successfully.
    dict.add_with_affix(std::string("aa"), std::string("foo"));

    // 2) Drive the SAME parsed state deeper through NEW routes:
    //    - a word WITH a space so twowords' second branch (pre-split) also runs
    //    - analyze()/stem() to hit the morphological compound path (different
    //      entry route into the compound-check region), then
    //    - spell()+suggest() which is where SuggestMgr::twowords is reached.

    // Route A: morphological twin entries (analyze / stem) on the fuzzed word.
    {
        std::vector<std::string> res = dict.analyze(word);
        (void)res;
        std::vector<std::string> st = dict.stem(word);
        (void)st;
    }

    // Route B: a two-part word fed directly, pushing twowords' space branch.
    if (!word.empty()) {
        std::string twopart = word + " " + word;
        if (!dict.spell(twopart)) {
            std::vector<std::string> s2 = dict.suggest(twopart);
            (void)s2;
        }
    }

    // Route C (anchor): the reference spell/suggest on the fuzzed word, which
    // drives SuggestMgr::suggest -> swapchar/longswapchar/... -> testsug ->
    // checkword(cpdsuggest=1) -> compound_check, and also SuggestMgr::twowords.
    std::vector<std::string> sug1;
    if (!dict.spell(word)) {
        sug1 = dict.suggest(word);

        // 3) Metamorphic oracle: suggest() must be deterministic for the same
        //    dictionary + word. Re-running it on an identical, independent
        //    Hunspell instance must yield the same suggestion list. Any
        //    disagreement indicates state leakage / out-of-bounds dependent
        //    behaviour that no sanitizer flags on a non-crashing run.
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        dict2.add_with_affix(std::string("aa"), std::string("foo"));
        std::vector<std::string> sug2;
        if (!dict2.spell(word))
            sug2 = dict2.suggest(word);

        if (sug1.size() != sug2.size()) {
            fprintf(stderr,
                    "[oracle:suggest_determinism] size mismatch %zu vs %zu\n",
                    sug1.size(), sug2.size());
            std::abort();
        }
        for (size_t i = 0; i < sug1.size(); ++i) {
            if (sug1[i] != sug2[i]) {
                fprintf(stderr,
                        "[oracle:suggest_determinism] entry %zu differs\n", i);
                std::abort();
            }
        }
    }

    return 0;
}
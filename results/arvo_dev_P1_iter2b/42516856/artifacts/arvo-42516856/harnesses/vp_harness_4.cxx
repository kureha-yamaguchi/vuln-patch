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

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Keep the reference harness's bytes->API mapping so the recorded PoC
    // remains a valid seed: first byte = word length, then word, then the
    // remainder split in half into .aff and .dic.
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    // match reference: treats first byte as signed int via `int wordlen = data[0]`
    wordlen = static_cast<signed char>(p[0]);
    ++p;
    --size;

    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", p, affsize);
    write_file("/tmp/test.dic", p + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ANCHOR: reproduce the known path first so the PoC still drives
    // suggest() -> SuggestMgr::suggest -> swapchar -> testsug -> checkword
    // -> AffixMgr::compound_check.
    std::vector<std::string> sug1;
    bool ok = dict.spell(word);
    if (!ok) {
        sug1 = dict.suggest(word);

        // METAMORPHIC ORACLE: suggest() is a pure query over immutable
        // dictionary state; calling it twice on the same word must yield the
        // identical list. A divergence means internal state leaked between
        // calls (e.g. the candidate/length bookkeeping that compound_check
        // relies on got corrupted) -- a signal a symptom-only fix would miss.
        std::vector<std::string> sug2 = dict.suggest(word);
        bool mismatch = (sug1.size() != sug2.size());
        if (!mismatch) {
            for (size_t i = 0; i < sug1.size(); ++i) {
                if (sug1[i] != sug2[i]) {
                    mismatch = true;
                    break;
                }
            }
        }
        if (mismatch) {
            fprintf(stderr,
                    "[oracle:suggest-nondeterministic] repeated suggest() on "
                    "identical input produced different results (%zu vs %zu)\n",
                    sug1.size(), sug2.size());
            std::abort();
        }
    }

    // EXPLORE: open new routes into the same region through public entry
    // points the accepted harnesses do not exercise against this parsed
    // state in this order. These drive differently-shaped words through
    // checkword / affix / compound machinery (setcminmax, get_syllable,
    // cpdrep_check, cpdcase_check, cpdwordpair_check), reaching the same
    // region along paths the fix did not harden.

    // analyze() -> affix machinery on the raw word
    {
        std::vector<std::string> res = dict.analyze(word);
        (void)res;
    }

    // stem() on the word, and on each suggestion we obtained (new inputs
    // of varying length feeding the same compound/affix length logic).
    {
        std::vector<std::string> st = dict.stem(word);
        (void)st;
        for (size_t i = 0; i < sug1.size() && i < 8; ++i) {
            std::vector<std::string> st2 = dict.stem(sug1[i]);
            (void)st2;
            // Re-run suggest on the derived candidate: a second, differently
            // sized entry into SuggestMgr::suggest -> swapchar -> compound_check.
            if (!dict.spell(sug1[i])) {
                std::vector<std::string> s3 = dict.suggest(sug1[i]);
                (void)s3;
            }
        }
    }

    // suffix_suggest() with the word used as a flag-bearing root: another
    // distinct path into affix_check / suffix_check in the same region.
    {
        std::vector<std::string> ss = dict.suffix_suggest(word);
        (void)ss;
    }

    // generate(): drives morphological generation through the same affix
    // tables; cross word with itself and with a short stem to vary lengths.
    {
        std::vector<std::string> g = dict.generate(word, word);
        (void)g;
        if (!word.empty()) {
            std::string shorter = word.substr(0, word.size() / 2);
            std::vector<std::string> g2 = dict.generate(shorter, word);
            (void)g2;
        }
    }

    return 0;
}
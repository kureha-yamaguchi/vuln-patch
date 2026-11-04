#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data_in, size_t size) {
    if (size < 1)
        return 0;

    // Preserve the reference harness byte-to-API mapping EXACTLY so the
    // recorded PoC still drives the same path (first byte = wordlen).
    const char* data = reinterpret_cast<const char*>(data_in);
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    try {
        std::ofstream wrd("/tmp/test.word",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        wrd.write(data, wordlen);
        wrd.close();

        std::string word(data, wordlen);
        data += wordlen;
        size -= wordlen;

        size_t affsize = size / 2;
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();

        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // ---- ANCHOR: the exact reference mapping into suggest() ----
        // This reaches SuggestMgr::suggest -> swapchar/longswapchar ->
        // testsug -> checkword -> compound_check, the crash region.
        if (!dict.spell(word)) {
            std::vector<std::string> slst = dict.suggest(word);

            // ---- EXPLORE: open NEW routes into the same region that the
            // reference harness never takes. H3 focuses on longswapchar,
            // which fires most readily on short / length-boundary words;
            // drive variant candidate words so the suggest engine exercises
            // longswapchar (non-adjacent swaps) across different lengths and
            // capitalisation branches (captype INITCAP / HUHCAP / NOCAP).
            // Each is a fresh entry into suggest_internal with a different
            // scw, so the cmin/cmax bound math in compound_check is probed
            // with different candidate lengths.

            // Variant 1: a short slice of the word (length-boundary cases
            // are exactly where longswapchar's candidate lengths push cmax
            // near the buffer edge).
            if (word.size() >= 2) {
                std::string shortw = word.substr(0, (word.size() > 5) ? 5 : word.size());
                if (!dict.spell(shortw))
                    dict.suggest(shortw);
            }

            // Variant 2: force an uppercase-initial word so suggest_internal
            // takes the INITCAP branch (a second suggest() call on the
            // lowercased form), re-entering longswapchar via a different
            // captype path not hit by the raw PoC.
            if (!word.empty()) {
                std::string capw(word);
                if (capw[0] >= 'a' && capw[0] <= 'z')
                    capw[0] = (char)(capw[0] - 'a' + 'A');
                else
                    capw[0] = 'A';
                if (!dict.spell(capw))
                    dict.suggest(capw);
            }

            // Variant 3: an all-caps form (ALLCAP / HUHCAP captype branches),
            // another distinct suggest_internal path feeding the same
            // mutators -> checkword -> compound_check.
            if (!word.empty()) {
                std::string upw;
                upw.reserve(word.size());
                for (char c : word) {
                    if (c >= 'a' && c <= 'z')
                        upw.push_back((char)(c - 'a' + 'A'));
                    else
                        upw.push_back(c);
                }
                if (!dict.spell(upw))
                    dict.suggest(upw);
            }

            // Variant 4: append a dot to exercise the abbrev (abbv) branch,
            // which triggers a second suggest() call inside suggest_internal
            // with the '.'-terminated string — a different candidate length
            // feeding the same compound_check index arithmetic.
            {
                std::string dotw(word);
                dotw.push_back('.');
                if (!dict.spell(dotw))
                    dict.suggest(dotw);
            }

            (void)slst;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
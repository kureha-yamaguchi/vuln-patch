#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <algorithm>

// H3: SuggestMgr::longswapchar — reach AffixMgr::compound_check via the
// cpdsuggest==1 pass of SuggestMgr::suggest, driven by Hunspell::suggest.
//
// We keep the REFERENCE harness byte-to-API mapping EXACTLY so the recorded
// PoC still anchors the known crash, then diverge by driving the SAME parsed
// dictionary with additional word variants (reversed, non-adjacent-swapped,
// padded) so that longswapchar produces candidates of the same/altered length
// that flow into compound_check along routes the reference harness never takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // ---- VERBATIM reference mapping (anchors the PoC) ----
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- Anchor: exactly the reference path (PoC reproduces here) ----
    if (!dict.spell(word)) {
        dict.suggest(word);
    }

    // ---- NEW ROUTE: drive the SAME parsed dialect with word variants that
    //      make longswapchar / compound_check see different candidate lengths.
    //      longswapchar swaps NON-adjacent characters, so a word where the
    //      first and some later char differ yields candidates of the same
    //      length as the word; these then go to checkword(cpdsuggest=1) ->
    //      compound_check, exercising the past-the-end index read for a
    //      candidate buffer that swapchar's path may already have guarded.

    if (!word.empty() && word.size() < 200) {
        // Variant 1: reversed word (hits a different entry branch / ordering
        // of candidate generation; longswapchar then operates on a word whose
        // swap positions differ from the original).
        std::string rev(word.rbegin(), word.rend());
        if (!dict.spell(rev))
            dict.suggest(rev);

        // Variant 2: a word with distinct ends so longswapchar's
        // non-adjacent swaps actually produce new candidates that reach
        // compound_check. Rotate the middle to force differing positions.
        std::string rot(word);
        if (rot.size() >= 3) {
            std::rotate(rot.begin() + 1, rot.begin() + 2, rot.end());
            if (!dict.spell(rot))
                dict.suggest(rot);
        }

        // Variant 3: pad the word by one byte so cmax shifts relative to the
        // pattern positions (candidate length != original), probing the
        // bound assumption on a differently-sized candidate buffer.
        std::string padded(word);
        padded.push_back(word[0]);
        if (!dict.spell(padded))
            dict.suggest(padded);

        // Variant 4: short prefix of the word — short candidates can make
        // cmax / pattern3 compare run past the candidate end in compound_check.
        if (word.size() >= 2) {
            std::string shortw = word.substr(0, word.size() / 2 + 1);
            if (!dict.spell(shortw))
                dict.suggest(shortw);
        }
    }

    return 0;
}
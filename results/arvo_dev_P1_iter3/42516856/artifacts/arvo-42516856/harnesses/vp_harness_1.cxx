#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// Harness for H2: drive the parsed aff/dic state into the morphological
// analysis path (Hunspell::analyze -> SuggestMgr::suggest_morph ->
// AffixMgr::compound_check_morph) and the stemming path, besides the
// original spell/suggest route. The byte layout is the same as the
// project's own affdicfuzzer, so the recorded PoC is a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *udata, size_t size)
{
    if (size < 1)
        return 0;
    const char *data = reinterpret_cast<const char *>(udata);

    // First byte is the length of the following word, as in the reference harness.
    size_t wordlen = udata[0];
    ++data;
    --size;
    if (wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split the rest in two: aff and dic.
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // 1) Morphological analysis of the full word. This reaches
    //    compound_check_morph, which has the same split loop and the same
    //    CHECKCOMPOUNDPATTERN, triple and case logic as compound_check.
    std::vector<std::string> morph = dict.analyze(word);

    // 2) Stemming, both directly and from the analysis output.
    std::vector<std::string> stems = dict.stem(word);
    if (!morph.empty()) {
        std::vector<std::string> stems2 = dict.stem(morph);
        (void)stems2;
    }

    // 3) Analyze shorter variants of the word. These vary word.size()
    //    relative to split indices computed on a rewritten copy.
    if (word.size() > 1) {
        std::string shorter(word, 0, word.size() - 1);
        dict.analyze(shorter);
        std::string tail(word, 1);
        dict.analyze(tail);
    }

    // 4) Original route: spell, and if the word is wrong, suggest. Then run
    //    analyze and stem on every suggestion. The suggestions are short
    //    strings that came out of the compound checker.
    if (!dict.spell(word)) {
        std::vector<std::string> sugs = dict.suggest(word);
        size_t n = 0;
        for (size_t i = 0; i < sugs.size() && n < 8; ++i, ++n) {
            dict.analyze(sugs[i]);
            dict.stem(sugs[i]);
        }
    }

    return 0;
}
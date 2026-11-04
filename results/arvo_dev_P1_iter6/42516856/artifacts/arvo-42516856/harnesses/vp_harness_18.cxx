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

// H6 route: drive the parsed compound dialect through the morphological
// generation/analysis public API (Hunspell::generate) rather than through
// suggest(). generate() exercises AffixMgr::compound_check_morph, the
// morphological twin of compound_check, which mirrors the same
// i/cmin/cmax + CHECKCOMPOUNDPATTERN/TRIPLE word indexing. This is a
// public entry point that no accepted harness in this set calls.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char *data = reinterpret_cast<const char *>(data8);

    // ---- keep the reference harness's byte-to-API mapping EXACTLY ----
    // first byte = word length
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split remainder into aff and dic halves (same as reference)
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

    // ---- NEW ROUTE: morphological generation path (H6) ----
    // generate() takes the fuzzed word as both the target form and the
    // example-word side, driving the same parsed compound settings into the
    // morphological compound_check_morph twin. This does not call any of the
    // already-covered entry points (suggest/analyze/stem/spell/checkword/
    // compound_check/get_compound/begin/end).

    // generate(word, example): produce morphologically-derived forms.
    // Use the word against itself and against a derived second word so the
    // generation engine has to run the compound/morph analysis over both.
    std::vector<std::string> gen1 = dict.generate(word, word);

    // A second-form variant: splice part of the word so the "example" side
    // has a different length than the target, shifting cmin/cmax relative to
    // any CHECKCOMPOUNDPATTERN positions inside compound_check_morph.
    if (!word.empty()) {
        std::string ex2 = word.substr(word.size() / 2);
        std::vector<std::string> gen2 = dict.generate(word, ex2);

        // Feed back a generated form (if any) as a fresh generation target.
        // This re-enters the morphological path with a candidate whose length
        // may not match what the parsed cmin/cmax expect.
        if (!gen2.empty())
            dict.generate(gen2[0], word);
    }

    // Also drive the vector-of-examples overload of generate() so the engine
    // iterates multiple example words through the morph compound checker.
    {
        std::vector<std::string> examples;
        examples.push_back(word);
        if (word.size() > 1)
            examples.push_back(word.substr(1));
        if (!word.empty())
            examples.push_back(word.substr(0, word.size() - 1));
        std::vector<std::string> gen3 = dict.generate(word, examples);
        if (!gen3.empty())
            dict.generate(gen3[0], examples);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
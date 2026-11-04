#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// H6 route: drive the PoC word into the compound-analysis region through
// PUBLIC morphological-generation and dictionary-mutation entry points
// (generate / add / remove / suffix_suggest) rather than suggest/spell/analyze/stem.
// These exercise HunspellImpl::checkword and the morphological compound twin
// via drivers that no accepted harness calls.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char *data = reinterpret_cast<const char *>(data8);

    // ---- EXACT reference byte-to-API mapping (keeps the PoC valid) ----
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::string affbody(data, affsize);
    std::string dicbody(data + affsize, size - affsize);

    // Container shaping: prepend compound-enabling .aff directives so the
    // generation/analysis drivers take the get_compound() path into
    // compound_check / compound_check_morph. The fuzzer still owns the
    // remainder of the aff body, so it can mutate COMPOUNDMIN / pattern
    // lengths / encoding freely.
    std::string aff;
    aff += "COMPOUNDMIN 1\n";
    aff += "COMPOUNDFLAG A\n";
    aff += "CHECKCOMPOUNDTRIPLE\n";
    aff += "SIMPLIFIEDTRIPLE\n";
    aff += affbody;

    // Dictionary: ensure at least one stem carries the compound flag and a
    // morph field so morphological generation/analysis has material to work on.
    std::string dic;
    dic += "3\n";
    dic += "a/A\tst:a po:noun\n";
    dic += "ab/A\tst:ab po:noun\n";
    dic += dicbody;

    {
        std::ofstream af("/tmp/h6.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        af.write(aff.data(), aff.size());
    }
    {
        std::ofstream df("/tmp/h6.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        df.write(dic.data(), dic.size());
    }

    Hunspell dict("/tmp/h6.aff", "/tmp/h6.dic");

    // ---- NEW ROUTE: public entry points NOT used by accepted harnesses ----

    // 1) Morphological generation by example word: generate(result, word, word2).
    //    This drives the fuzzed word through the analysis+compound machinery
    //    via a driver distinct from suggest/spell/analyze/stem.
    {
        std::vector<std::string> gen = dict.generate(word, word);
        if (!gen.empty()) {
            // Feed a generated form back in (re-entrant exploration).
            std::vector<std::string> gen2 = dict.generate(gen.front(), word);
            (void)gen2;
        }
    }

    // 2) suffix_suggest: another public entry point into affix/compound code.
    {
        std::vector<std::string> sfx = dict.suffix_suggest(word);
        (void)sfx;
    }

    // 3) Dictionary mutation re-entry: add the fuzzed word with compound flag,
    //    then exercise generation again so the compound-first-part lookup can
    //    now succeed on the fuzzed word itself, pushing it into compound_check.
    {
        dict.add(word);
        std::vector<std::string> gen3 = dict.generate(word, word);
        (void)gen3;
        dict.remove(word);
    }

    // 4) generate with an explicit description vector (the second generate
    //    overload) — a distinct driver again.
    {
        std::vector<std::string> desc;
        desc.push_back("st:a po:noun");
        std::vector<std::string> gen4 = dict.generate(word, desc);
        (void)gen4;
    }

    return 0;
}
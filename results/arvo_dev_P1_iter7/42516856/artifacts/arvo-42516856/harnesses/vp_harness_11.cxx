/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* H4 variant: drive the fuzzed dictionary + word through the morphological
 * analysis entry points (Hunspell::analyze / Hunspell::stem) which reach the
 * compound_check_morph twin and the same setcminmax/split logic, in addition
 * to the suggest anchor. This opens a public route into the region that no
 * accepted harness has taken (analyze/stem), while preserving the reference
 * harness's exact byte-to-API mapping so the recorded PoC still anchors.
 */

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    if (size < 1)
        return 0;

    // --- EXACT reference byte-to-API mapping (keep the PoC valid) ---
    const char* data = reinterpret_cast<const char*>(data_u);

    // use first byte as len of following word to feed into the spell checking
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;

    std::ofstream wrd("/tmp/test.word",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    wrd.write(data, wordlen);
    wrd.close();

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // take the rest and split into two, to make aff and dic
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

    // --- NEW ROUTE FIRST: morphological analysis entry points ---
    // analyze() / stem() are public Hunspell APIs that no accepted harness
    // drives. They walk the same cleaned word through compound_check_morph /
    // the same setcminmax + split-index logic as the suggest path, so a fix
    // confined to the suggest/compound_check branch would leave them exposed.
    // On the fixed build (where the suggest crash is gone) this whole block
    // runs and the fuzzer explores the morphology region from here.
    {
        std::vector<std::string> morph = dict.analyze(word);
        (void)morph;
    }
    {
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;

        // feed the stem results back through analyze/stem (re-entrant use of
        // the same parsed dictionary state with differently-sized words that
        // still carry the compound flags).
        for (size_t j = 0; j < stems.size() && j < 4; ++j) {
            std::vector<std::string> a2 = dict.analyze(stems[j]);
            (void)a2;
            std::vector<std::string> s2 = dict.stem(stems[j]);
            (void)s2;
        }
    }

    // --- ANCHOR: original suggest route (keeps the PoC reproducing) ---
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
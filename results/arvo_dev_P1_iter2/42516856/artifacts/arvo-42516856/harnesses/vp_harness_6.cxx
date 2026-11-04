/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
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

// This harness opens a NEW ROUTE into the suggest/compound_check region by
// driving the same bytes-to-API mapping used by the reference harness
// (first byte = word length, remainder split into .aff and .dic), but then
// reaching the under-fuzzed region through additional public entry points
// (analyze / stem / suffix_suggest / generate / add_with_affix) BEFORE
// the anchored suggest() call that reproduces the known crash path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // use first byte as len of following word to feed into the spell checking
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // take the rest and split into two, to make aff and dic
    size_t affsize = size / 2;

    std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- NEW ROUTE: drive the same input through additional public entry
    // points that exercise the affix/compound machinery before suggest(). ---

    // analyze() returns a vector<string> in this checkout.
    {
        std::vector<std::string> res = dict.analyze(word);
    }

    // stem() with the vector<string> overload.
    {
        std::vector<std::string> res = dict.stem(word);
    }

    // suffix_suggest() with the vector<string> overload.
    {
        std::vector<std::string> res = dict.suffix_suggest(word);
    }

    // generate() exercises morphological generation (another route-in).
    if (!word.empty()) {
        std::vector<std::string> res = dict.generate(word, word);
    }

    // Dynamically add the fuzzed word with an affix flag to perturb the
    // dictionary state, so the subsequent suggest() runs over a mutated
    // dictionary (a different path into compound_check).
    if (!word.empty()) {
        dict.add_with_affix(word, word);
    }

    // --- ANCHOR: the recorded PoC crashes here, in the compound_check path
    // reached from suggest(). Keep the exact bytes-to-API mapping. ---
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
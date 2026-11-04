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

// H3 probe: SuggestMgr::longswapchar -> testsug -> checkword -> compound_check
// (cpdsuggest loop), non-utf8 dictionary, same aff/dic container as the
// project's own target. The fuzzer owns the word, the .aff (CHECKCOMPOUNDPATTERN,
// COMPOUNDMIN, compound flags) and the .dic.

static std::string longswap_variant(const std::string& w) {
    // Produce a word that differs from w by one swap of NON-adjacent chars
    // (distance >= 2). longswapchar on this variant regenerates w (and other
    // distance-swapped candidates) as compound candidates, so the cpdsuggest
    // pass of compound_check sees candidates of exactly the fuzzed length.
    std::string v(w);
    if (v.size() < 3)
        return v;
    unsigned h = 0;
    for (size_t k = 0; k < w.size(); ++k)
        h = h * 31u + (unsigned char)w[k];
    size_t i = h % (v.size() - 2);
    size_t span = v.size() - i - 2;           // >= 1
    size_t j = i + 2 + ((h >> 8) % span);     // j in [i+2, size-1]
    std::swap(v[i], v[j]);
    return v;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as the reference harness: first byte is word length
    size_t wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if (wordlen > size)
        return 0;

    std::ofstream wrd("/tmp/test.word", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    wrd.write(data, wordlen);
    wrd.close();

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        bool ok = false;
        try {
            ok = dict.spell(word);
        } catch (...) {
            return 0;
        }
        if (ok)
            return 0;

        // New route (before the anchored call): morphological analysis and
        // stemming of the same word walk the compound machinery over the same
        // parsed aff/dic state.
        try {
            std::vector<std::string> a = dict.analyze(word);
            (void)a;
            std::vector<std::string> s = dict.stem(word);
            (void)s;
        } catch (...) {
            return 0;
        }

        std::string variant = longswap_variant(word);

        // Anchored call, identical bytes-to-API mapping to the reference target.
        try {
            std::vector<std::string> sl = dict.suggest(word);
            (void)sl;
        } catch (...) {
            return 0;
        }

        // H3: drive longswapchar with a word whose distance-swap candidates
        // include the original fuzzed word; then add the original as a runtime
        // dictionary word and re-run, changing which mutator returns early and
        // letting the compound cycle (cpdsuggest==1) run longswapchar too.
        if (variant != word) {
            try {
                std::vector<std::string> sl2 = dict.suggest(variant);
                (void)sl2;
            } catch (...) {
                return 0;
            }
            try {
                dict.add(variant);
                std::vector<std::string> sl3 = dict.suggest(word);
                (void)sl3;
            } catch (...) {
                return 0;
            }
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
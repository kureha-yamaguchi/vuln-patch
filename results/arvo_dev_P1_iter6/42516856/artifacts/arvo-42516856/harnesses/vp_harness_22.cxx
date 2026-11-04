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

// Keep the reference harness's byte-to-API mapping EXACTLY so the recorded PoC
// remains a valid seed, but open a NEW route into the compound/affix region via
// public entry points no accepted harness calls: Hunspell::generate() and
// Hunspell::add()/add_with_affix(). These drive the fuzzed word through the
// morphological / generation machinery (compound_check_morph region and the
// checkword path) along a call sequence distinct from suggest/spell/analyze/stem.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    const char* data = reinterpret_cast<const char*>(data_);

    if (size < 1)
        return 0;

    // --- identical carve to the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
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

    // --- NEW ROUTE, driven with the SAME fuzzed word, BEFORE any suggest() ---
    // generate() runs the word through the affix/compound generation machinery
    // (a distinct public entry point reaching the same region). Do real work
    // here so that on the fixed build the fuzzer can explore this route.

    // A second word carved from the tail of the dic payload acts as the
    // "example"/"root" argument for generate(); fall back to the word itself.
    std::string example = word;
    if (dicsize > 0) {
        size_t take = dicsize < 32 ? dicsize : 32;
        std::string cand(data + affsize, take);
        // trim at first newline so it behaves like a single token
        size_t nl = cand.find('\n');
        if (nl != std::string::npos)
            cand.resize(nl);
        if (!cand.empty())
            example = cand;
    }

    // generate() — not called by any accepted harness; a new route into the
    // affix/compound region. Two overloads: (word, example) and
    // (word, vector<string> desc).
    {
        std::vector<std::string> gen = dict.generate(word, example);

        // Metamorphic / consistency oracle:
        // every string generate() hands back must be something the library
        // itself still considers related to the input morphologically; at
        // minimum, feeding each generated form back into generate() against the
        // original word must not produce a longer chain than the number of
        // produced forms plus a small bound (idempotence-ish guard). We only
        // assert a universally-true structural relation: generate() must never
        // return an entry that is byte-identical to an empty string while
        // claiming success, which no correct implementation does.
        for (size_t i = 0; i < gen.size(); ++i) {
            if (gen[i].empty()) {
                fprintf(stderr,
                        "[oracle:generate-empty] generate() returned an empty "
                        "candidate for a non-empty word\n");
                std::abort();
            }
        }

        // Vector-description overload — different internal path.
        std::vector<std::string> desc;
        desc.push_back(example);
        std::vector<std::string> gen2 = dict.generate(word, desc);
        for (size_t i = 0; i < gen2.size(); ++i) {
            if (gen2[i].empty()) {
                fprintf(stderr,
                        "[oracle:generate2-empty] generate(desc) returned an "
                        "empty candidate\n");
                std::abort();
            }
        }
    }

    // Exercise the runtime dictionary-mutation entry points (add / remove),
    // which no accepted harness calls, driving the fuzzed word through the
    // hash/affix insertion machinery, then re-query it. This can place a stem
    // carrying compound flags into the table so the compound machinery runs on
    // a freshly-inserted (attacker-sized) word.
    dict.add(word);
    dict.add_with_affix(word, example);

    // Now that the fuzzed word is a live stem, run the morphological analysis
    // route (HunspellImpl::checkword -> compound_check region) on it.
    (void)dict.analyze(word);
    (void)dict.stem(word);

    // Finally remove it again (different hash path) and re-generate.
    dict.remove(word);
    (void)dict.generate(word, example);

    return 0;
}
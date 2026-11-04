#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// H3: drive SuggestMgr's edit-distance generators (longswapchar / extrachar /
// forgotchar / movechar / badcharkey) into AffixMgr::compound_check via the
// cpdsuggest==1 pass.  Those generators feed freshly-allocated candidate
// strings of differing lengths (len+1, len-1) into compound_check, so the
// same cmax-vs-size assumption can be violated with candidate lengths the PoC
// shape alone does not produce.  We keep the reference harness's exact
// byte-to-API mapping for the anchor, then explore by re-invoking suggest()
// on length-varied forms of the same word so the fuzzer can push len-1/len+1
// candidates across the boundary.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // --- reference byte-to-API mapping (must stay identical for the PoC) ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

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

    // --- anchor: same path the reference harness drives, same word bytes ---
    // spell() first (exercises HunspellImpl::checkword route too), then
    // suggest() which runs the cpdsuggest==1 pass with all edit generators.
    if (!dict.spell(word)) {
        std::vector<std::string> s1 = dict.suggest(word);
        (void)s1;
    }

    // --- EXPLORE around the anchor: feed length-varied candidates so that the
    //     forgotchar (+1) / extrachar (-1) / movechar / longswapchar
    //     generators see candidate strings straddling the cmin/cmax boundary.
    //     Each of these words goes through the full suggest() pass again, so
    //     the inner generators regenerate len+/-1 candidates from them.  This
    //     opens the extrachar/forgotchar branches of SuggestMgr::suggest that
    //     the swapchar-shaped PoC does not exercise. ---

    if (!word.empty()) {
        // word with one char removed from the end (len-1 driver)
        std::string shorter = word.substr(0, word.size() - 1);
        if (!shorter.empty() && !dict.spell(shorter)) {
            std::vector<std::string> s2 = dict.suggest(shorter);
            (void)s2;
        }

        // word with its first char removed (shifts the split index)
        if (word.size() > 1) {
            std::string shifted = word.substr(1);
            if (!dict.spell(shifted)) {
                std::vector<std::string> s3 = dict.suggest(shifted);
                (void)s3;
            }
        }
    }

    // word with one extra byte appended, drawn from the word's own first byte
    // (len+1 driver for the forgotchar/extrachar branch; may introduce a
    // trailing UTF-8 continuation-byte tail without re-encoding the PoC).
    {
        std::string longer(word);
        unsigned char tail = word.empty() ? 0x80u : (unsigned char)word[0];
        longer.push_back((char)tail);
        if (!dict.spell(longer)) {
            std::vector<std::string> s4 = dict.suggest(longer);
            (void)s4;
        }
    }

    return 0;
}
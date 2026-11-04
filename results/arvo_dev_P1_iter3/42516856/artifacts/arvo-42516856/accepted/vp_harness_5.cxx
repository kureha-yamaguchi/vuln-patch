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

// H5 probe: UTF-8 continuation-byte skip loop in AffixMgr::compound_check.
// Keeps the reference harness' bytes->(word, aff, dic) mapping, then, on a
// separate Hunspell instance, registers continuation-byte variants of the
// word as dictionary stems sharing the word's affix/compound flags
// (add_with_affix), so compound_check's first-part lookup can succeed on
// runs of 0x80-0xbf bytes. Those variants are driven through spell,
// suffix_suggest, generate and suggest before the anchored spell/suggest.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same as reference: first byte (as plain char) is the word length
    int wordlen = static_cast<signed char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    // Carve continuation-byte parameters from the tail of the input (full range).
    unsigned char sel = size >= 1 ? (unsigned char)data[size - 1] : 0;
    unsigned char cnt = size >= 2 ? (unsigned char)data[size - 2] : 0;
    char cont = (char)(0x80 | (sel & 0x3f));          // always a UTF-8 continuation byte
    size_t n = (size_t)(cnt % 8) + 1;

    std::vector<std::string> variants;
    variants.push_back(word + std::string(n, cont));          // trailing continuation run
    variants.push_back(std::string(n, cont) + word);          // leading continuation run
    if (word.size() >= 2) {                                    // continuation run at a split point
        size_t mid = (size_t)sel % word.size();
        std::string v(word);
        v.insert(mid, std::string(n, cont));
        variants.push_back(v);
    }
    variants.push_back(std::string(n, cont));                  // pure continuation stem

    // New route on a separate instance so the anchored instance below stays
    // identical to the reference harness' state.
    {
        Hunspell probe("/tmp/test.aff", "/tmp/test.dic");
        if (!word.empty()) {
            for (size_t k = 0; k < variants.size(); ++k) {
                if (variants[k].size() > 200)
                    continue;
                probe.add_with_affix(variants[k], word);
            }
        }
        for (size_t k = 0; k < variants.size(); ++k) {
            const std::string& v = variants[k];
            if (v.size() > 200)
                continue;
            // spell path: HunspellImpl::checkword -> compound_check (is_sug=0)
            bool ok = probe.spell(v);
            std::string combo = v + v;
            probe.spell(combo);
            probe.suffix_suggest(v);
            if (!word.empty())
                probe.generate(v, word);
            if (!ok)
                probe.suggest(v);
        }
    }

    // Anchored call, same as reference harness.
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
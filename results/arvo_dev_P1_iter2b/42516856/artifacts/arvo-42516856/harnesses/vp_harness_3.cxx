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

// Same bytes->API mapping as the reference affdicfuzzer: first byte is the
// word length, then the word, then the remainder split in half into .aff/.dic.
// Before the anchored spell()/suggest() call we drive the same parsed
// dictionary state through sibling public entry points: input_conv (ICONV
// table), suffix_suggest and generate. After it (reachable on a fixed build),
// we re-suggest the ICONV-converted word, and add_with_affix() the word halves
// so compound flags propagate. That re-enters SuggestMgr::checkword ->
// AffixMgr::compound_check with a different dictionary state.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;

    int wordlen = static_cast<char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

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

    // New routes, driven with the same word before the anchored call.
    std::string conv;
    bool converted = dict.input_conv(word, conv);
    (void)dict.get_dic_encoding();
    std::vector<std::string> ssug = dict.suffix_suggest(word);
    std::vector<std::string> gen = dict.generate(word, word);
    (void)ssug;
    (void)gen;

    // Anchored call (keeps the recorded PoC meaningful).
    if (!dict.spell(word))
        dict.suggest(word);

    // Converted form takes the compound_check path with different bytes.
    if (converted && conv != word && !conv.empty()) {
        int info = 0;
        std::string root;
        if (!dict.spell(conv, &info, &root))
            dict.suggest(conv);
    }

    // Mutate the dictionary: give halves of the word the affix/compound
    // flags of each other, then re-run suggestion so the compound
    // machinery sees new stems.
    if (word.size() >= 2) {
        size_t k = word.size() / 2;
        std::string a = word.substr(0, k);
        std::string b = word.substr(k);
        dict.add_with_affix(a, b);
        dict.add_with_affix(b, a);
        dict.add_with_affix(word, a);
        if (!dict.spell(word))
            dict.suggest(word);
        std::string swapped = b + a;
        if (!dict.spell(swapped))
            dict.suggest(swapped);
    }

    return 0;
}
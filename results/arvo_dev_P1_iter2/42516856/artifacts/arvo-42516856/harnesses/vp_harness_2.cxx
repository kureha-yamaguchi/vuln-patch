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

// Same bytes -> API mapping as the reference affdicfuzzer:
//   byte 0         : length of the word
//   next wordlen   : the word
//   remainder      : first half -> .aff, second half -> .dic
//
// New route: before the anchored suggest() the same word and dictionary state
// go through input conversion (ICONV), spell() with info/root out-params,
// suffix_suggest() and generate(). After the anchor (on a fixed build) the
// dictionary is mutated at runtime with add()/remove(). Suggestions are then
// re-run, so compound_check is reached against a changed word list and on the
// ICONV-converted spelling of the word.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *udata, size_t size)
{
    const char *data = reinterpret_cast<const char *>(udata);
    if (size < 1)
        return 0;
    int wordlen = static_cast<signed char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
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

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- New route, driven before the anchored call ---
    // Input conversion (ICONV table) of the same word.
    std::string conv;
    bool converted = dict.input_conv(word, conv);

    // spell() with info/root out-params goes through HunspellImpl::checkword,
    // which also calls compound_check (with is_sug == 0).
    int info = 0;
    std::string root;
    bool good = dict.spell(word, &info, &root);

    // Suffix-based suggestion over the same parsed affix state.
    std::vector<std::string> sfx = dict.suffix_suggest(word);
    if (!root.empty() && root != word)
        dict.suffix_suggest(root);

    // Morphological generation using the word as its own model.
    if (word.size() < 64)
        dict.generate(word, word);

    // --- Anchor: same as the reference harness ---
    if (!good)
        dict.suggest(word);

    // --- Continue exploring on fixed builds ---
    // Suggest on the ICONV-converted spelling (a different string length and
    // content goes into swapchar/testsug/compound_check).
    if (converted && conv != word && !dict.spell(conv))
        dict.suggest(conv);

    // Mutate the dictionary at runtime: add a swapped variant of the word,
    // then re-run suggest so swapchar/checkword hit the new entry while the
    // compound pass is still reached.
    if (word.size() >= 2) {
        std::string variant(word);
        std::swap(variant[0], variant[1]);
        dict.add(variant);
        if (!dict.spell(word))
            dict.suggest(word);
        dict.remove(variant);
    }

    // Add each suffix-suggestion as a word, then suggest again.
    for (size_t i = 0; i < sfx.size() && i < 4; ++i)
        dict.add(sfx[i]);
    if (!sfx.empty() && !dict.spell(word))
        dict.suggest(word);

    return 0;
}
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

// Route: same bytes->(word, aff, dic) mapping as the reference harness, but
// first drive a dictionary that was extended through Hunspell::add_dic (a
// second HashMgr, so AffixMgr::lookup inside compound_check walks several
// hash managers) and through Hunspell::add_with_affix (runtime-added stems),
// before the reference-style spell/suggest anchor.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // use first byte as len of following word to feed into the spell checking
    int wordlen = data[0];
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

    // take the rest and split into into two, to make aff and dic
    size_t affsize = size / 2;
    std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    // Second copy of the dictionary, loaded as an extra dic via add_dic.
    std::ofstream dic2("/tmp/test2.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic2.write(data + affsize, dicsize);
    dic2.close();

    // --- New route: multi-dictionary instance ---
    {
        Hunspell multi("/tmp/test.aff", "/tmp/test.dic");
        multi.add_dic("/tmp/test2.dic");
        std::string enc = multi.get_dict_encoding();
        (void)enc;
        if (!multi.spell(word)) {
            std::vector<std::string> sugs = multi.suggest(word);
            (void)sugs;
        }

        // Runtime-added stem built from the word itself (a swapped variant, so
        // the word stays misspelt), then suggest again on the mutated state.
        if (word.size() >= 2 && word.size() < 256) {
            std::string variant(word);
            std::swap(variant[0], variant[1]);
            if (variant != word) {
                multi.add_with_affix(variant, word);
                if (!multi.spell(word)) {
                    std::vector<std::string> sugs2 = multi.suggest(word);
                    (void)sugs2;
                }
            }
        }
    }

    // --- Anchor: reference-style flow ---
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
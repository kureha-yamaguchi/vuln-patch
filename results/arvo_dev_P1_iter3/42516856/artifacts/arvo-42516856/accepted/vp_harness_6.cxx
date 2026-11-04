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
#include <algorithm>

// H1: drive AffixMgr::compound_check through the SPELL route
// (HunspellImpl::checkword -> compound_check with wordnum=0, words=NULL,
// is_sug=0) with the same short/permuted words the suggest path would
// produce, plus a second dictionary layered on via add_dic(), before the
// anchored suggest() call.

static void spell_variants(Hunspell& dict, const std::string& word) {
    int info = 0;
    std::string root;
    dict.spell(word, &info, &root);

    // Adjacent swaps (same candidate shapes as SuggestMgr::swapchar),
    // checked here via the spell path instead of SuggestMgr::checkword.
    size_t lim = std::min<size_t>(word.size(), 48);
    if (word.size() >= 2) {
        std::string cand(word);
        for (size_t i = 0; i + 1 < lim; ++i) {
            std::swap(cand[i], cand[i + 1]);
            dict.spell(cand);
            std::swap(cand[i], cand[i + 1]);
        }
        if (word.size() == 4 || word.size() == 5) {
            cand[0] = word[1];
            cand[1] = word[0];
            cand[2] = word[2];
            cand[cand.size() - 2] = word[cand.size() - 1];
            cand[cand.size() - 1] = word[cand.size() - 2];
            dict.spell(cand);
        }
    }

    // Truncations / single-char deletions: shorter buffers so split
    // positions computed after pattern rewriting land past word.size().
    for (size_t i = 0; i < lim; ++i) {
        std::string del(word);
        del.erase(i, 1);
        if (!del.empty())
            dict.spell(del);
    }
    for (size_t n = 1; n < lim; ++n) {
        dict.spell(word.substr(0, n));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as the reference harness: first byte (as char) = word length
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

    // 1) spell route into compound_check (is_sug = 0), on the word and its
    //    suggestion-shaped variants.
    spell_variants(dict, word);

    // 2) layer a second dictionary (same dic bytes) so lookup() inside
    //    compound_check walks multiple hash managers, then re-check.
    dict.add_dic("/tmp/test.dic");
    spell_variants(dict, word);

    // 3) anchor: the reference harness's call order.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
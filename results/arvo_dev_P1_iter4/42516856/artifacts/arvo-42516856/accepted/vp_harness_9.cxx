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

// H1: drive HunspellImpl::checkword -> AffixMgr::compound_check through the
// spell() path (is_sug == 0) on words of many lengths relative to COMPOUNDMIN.
// Also open a new route with add_with_affix(): the split pieces of the fuzz
// word inherit the flags of a dictionary entry, so the first and second word
// lookups inside compound_check succeed. Then the reference spell+suggest anchor.

static std::string first_dic_word(const char* dic, size_t dicsize) {
    // skip first line (word count), take the next non-empty line up to '/' or ws
    size_t p = 0;
    while (p < dicsize && dic[p] != '\n') ++p;
    while (p < dicsize) {
        ++p;  // skip '\n'
        size_t s = p;
        while (p < dicsize && dic[p] != '\n' && dic[p] != '/' &&
               dic[p] != ' ' && dic[p] != '\t' && dic[p] != '\r')
            ++p;
        if (p > s)
            return std::string(dic + s, p - s);
        while (p < dicsize && dic[p] != '\n') ++p;
    }
    return std::string();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as the reference harness: first byte (signed char) = word len
    int wordlen = static_cast<signed char>(data[0]);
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
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    std::string example = first_dic_word(data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // 1) spell path with info/root on the word itself
    {
        int info = 0;
        std::string root;
        dict.spell(word, &info, &root);
    }

    // 2) spell on prefixes / suffixes: lengths sweep around COMPOUNDMIN so the
    //    cmin/cmax and CHECKCOMPOUNDPATTERN arithmetic sees short words.
    size_t wl = word.size();
    size_t lim = wl < 24 ? wl : 24;
    for (size_t k = 1; k < lim; ++k) {
        dict.spell(word.substr(0, k));
        dict.spell(word.substr(wl - k));
    }
    // abbreviation path (trailing dot) through cleanword2 + checkword
    if (!word.empty() && wl < 200)
        dict.spell(word + ".");

    // 3) new route: add split pieces of the word with the flags of a dic entry,
    //    so compound_check's first/second-word lookups succeed, then re-spell.
    if (!example.empty() && wl >= 2 && wl < 200) {
        size_t splits = wl - 1 < 6 ? wl - 1 : 6;
        for (size_t s = 1; s <= splits; ++s) {
            size_t cut = (wl * s) / (splits + 1);
            if (cut == 0 || cut >= wl)
                continue;
            dict.add_with_affix(word.substr(0, cut), example);
            dict.add_with_affix(word.substr(cut), example);
        }
        int info = 0;
        std::string root;
        dict.spell(word, &info, &root);
        for (size_t k = 1; k < lim; ++k)
            dict.spell(word.substr(0, k));
    }

    // 4) anchor: same as reference harness
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
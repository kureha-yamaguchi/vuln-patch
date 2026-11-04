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

static void touch_results(const std::vector<std::string>& v, size_t& acc) {
    for (size_t i = 0; i < v.size(); ++i)
        acc += v[i].size();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // Same mapping as the reference harness: first byte (as signed char)
    // is the length of the word, rest is split into aff/dic halves.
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
        aff.close();
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
    size_t acc = 0;

    // ---- Exploration before the anchored call ----
    std::string enc = dict.get_dict_encoding();
    acc += enc.size();

    int info = 0;
    std::string root;
    bool good = dict.spell(word, &info, &root);
    acc += root.size() + (size_t)info;

    // Morphological entry points share affix/compound machinery.
    touch_results(dict.analyze(word), acc);
    touch_results(dict.stem(word), acc);
    if (word.size() < 64)
        touch_results(dict.generate(word, word), acc);

    // spellml path (XML API) without asking for suggestions.
    {
        std::string xml = "<?xml?><query type=\"analyze\"><word>";
        xml += word;
        xml += "</word></query>";
        touch_results(dict.suggest(xml), acc);
        std::string xml2 = "<?xml?><query type=\"stem\"><word>";
        xml2 += word;
        xml2 += "</word></query>";
        touch_results(dict.suggest(xml2), acc);
    }

    // Spell-check variants of the word: different lengths and casing reach
    // compound_check with different cmin/cmax and checkcpdtable alignment.
    if (!word.empty() && word.size() < 200) {
        std::string half = word.substr(0, word.size() / 2);
        if (!half.empty())
            (void)dict.spell(half);
        std::string ext = word + word.substr(0, 1);
        (void)dict.spell(ext);
        std::string up = word;
        if (up[0] >= 'a' && up[0] <= 'z')
            up[0] = static_cast<char>(up[0] - 'a' + 'A');
        (void)dict.spell(up);
        std::string dotted = word + ".";
        (void)dict.spell(dotted);
    }

    // Runtime dictionary modification, then spell again.
    if (!word.empty() && word.size() < 100) {
        std::string w2 = word + "s";
        dict.add(w2);
        (void)dict.spell(w2);
        dict.remove(w2);
        (void)dict.spell(w2);
    }

    // Suggestions for shorter/longer variants (different swapchar/compound
    // candidate shapes) before the anchored call.
    if (word.size() >= 2 && word.size() < 100) {
        std::string trunc = word.substr(0, word.size() - 1);
        if (!dict.spell(trunc))
            touch_results(dict.suggest(trunc), acc);
    }

    // ---- Anchored call (same as reference harness) ----
    if (!good && !dict.spell(word))
        touch_results(dict.suggest(word), acc);

    // Suffix suggestion family after the anchor.
    if (word.size() < 100)
        touch_results(dict.suffix_suggest(word), acc);

    if (acc == (size_t)-1)
        fprintf(stderr, "unreachable\n");
    return 0;
}
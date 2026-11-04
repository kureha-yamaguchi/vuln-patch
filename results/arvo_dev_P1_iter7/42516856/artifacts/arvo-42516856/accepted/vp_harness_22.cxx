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

// H6 route: morphological analysis twins of compound_check
// (AffixMgr::compound_check_morph) reached through analyze / stem /
// generate / suffix_suggest, driven on the same aff/dic/word layout as the
// reference harness so the recorded PoC remains a valid seed.

static void morph_pass(Hunspell& dict, const std::string& w) {
    // analyze -> compound_check_morph (cpdsuggest-free path)
    std::vector<std::string> morph = dict.analyze(w);
    // stem from the analysis result (stem(vector) overload)
    if (!morph.empty()) {
        std::vector<std::string> st = dict.stem(morph);
        // generate the word form from its own morphology
        std::vector<std::string> g = dict.generate(w, morph);
        (void)st;
        (void)g;
    }
    // stem(word) re-runs analysis internally
    std::vector<std::string> st2 = dict.stem(w);
    (void)st2;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // first byte is the length of the word (same mapping as reference)
    int wordlen = static_cast<signed char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // remaining bytes split into aff and dic, exactly as the reference does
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

    // 1) New route first: morphological analysis of the raw word, which
    //    goes through compound_check_morph with the same cmin/cmax/word[i±1]
    //    assumptions as compound_check.
    morph_pass(dict, word);

    // generate(word, word2): analyses word2 and generates forms of word.
    // Use the word as its own example and the reversed word as a variant
    // candidate of differing byte layout (trailing continuation bytes move
    // to the front, leading bytes to the end).
    {
        std::vector<std::string> g1 = dict.generate(word, word);
        (void)g1;
        std::string rev(word.rbegin(), word.rend());
        std::vector<std::string> g2 = dict.generate(word, rev);
        (void)g2;
        morph_pass(dict, rev);
    }

    // suffix_suggest: another analysis-side entry that walks affix tables
    {
        std::vector<std::string> ss = dict.suffix_suggest(word);
        size_t n = 0;
        for (size_t i = 0; i < ss.size() && n < 4; ++i, ++n)
            morph_pass(dict, ss[i]);
    }

    // spell with info/root (HunspellImpl::checkword -> compound_check is_sug=0)
    int info = 0;
    std::string root;
    bool good = dict.spell(word, &info, &root);
    if (!root.empty())
        morph_pass(dict, root);

    // 2) Anchor: the reference's suggest call, then analyse each suggestion
    //    (suggestion strings are fresh heap copies of differing lengths).
    if (!good) {
        std::vector<std::string> sugs = dict.suggest(word);
        size_t n = 0;
        for (size_t i = 0; i < sugs.size() && n < 8; ++i, ++n)
            morph_pass(dict, sugs[i]);
    }

    return 0;
}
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

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

// Drive the parsed dictionary through query / transform APIs that reach
// HunspellImpl::checkword -> AffixMgr::compound_check (spell path) and the
// morphological analysis paths, without yet issuing the anchored suggest.
static void explore_queries(Hunspell& d, const std::string& word) {
    int info = 0;
    std::string root;
    d.spell(word, &info, &root);

    std::vector<std::string> an = d.analyze(word);
    std::vector<std::string> st = d.stem(word);
    if (!an.empty()) {
        std::vector<std::string> st2 = d.stem(an);
        (void)st2;
    }
    if (!st.empty()) {
        std::vector<std::string> g = d.generate(word, st[0]);
        (void)g;
    }

    // Spell transformed variants: these feed compound_check with words whose
    // length/byte layout differs from the original (same assumption probed
    // via HunspellImpl::checkword instead of SuggestMgr::checkword).
    if (word.size() >= 2) {
        std::string sw(word);
        std::swap(sw[0], sw[1]);
        d.spell(sw);
        std::string rev(word.rbegin(), word.rend());
        d.spell(rev);
        std::string trunc = word.substr(0, word.size() - 1);
        d.spell(trunc);
    }
    std::string dotted = word + ".";
    d.spell(dotted);

    // Simplified XML API (spellml) – analyze/stem modes are safe-ish
    // entries into a different branch of suggest_internal.
    std::string xml_an = std::string("<?xml?><query type=\"analyze\"><word>") +
                         word + "</word></query>";
    d.suggest(xml_an);
    std::string xml_st = std::string("<?xml?><query type=\"stem\"><word>") +
                         word + "</word></query>";
    d.suggest(xml_st);

    d.get_dict_encoding();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as the reference harness: first byte (as signed char)
    // is the length of the word that follows
    int wordlen = static_cast<signed char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    write_file("/tmp/test.word", data, wordlen);

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // Second object: same aff/dic but forced UTF-8 so the *_utf suggestion
    // generators (swapchar_utf, longswapchar_utf, movechar_utf, ...) drive
    // compound_check with UTF-8 candidate strings.
    {
        std::string aff8 = "SET UTF-8\n";
        aff8.append(data, affsize);
        write_file("/tmp/test_u8.aff", aff8.data(), aff8.size());
        write_file("/tmp/test_u8.dic", data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- explore before the anchor ----
    explore_queries(dict, word);

    {
        Hunspell dict8("/tmp/test_u8.aff", "/tmp/test_u8.dic");
        explore_queries(dict8, word);
        if (!dict8.spell(word)) {
            std::vector<std::string> s8 = dict8.suggest(word);
            // check that every suggestion survives re-query without issue
            for (size_t i = 0; i < s8.size() && i < 4; ++i)
                dict8.spell(s8[i]);
        }
    }

    // Runtime dictionary mutation then re-query: adds a stem so compound
    // splitting finds more first/second parts.
    if (!word.empty() && word.size() < 64) {
        std::string half = word.substr(0, (word.size() + 1) / 2);
        dict.add(half);
        dict.spell(word);
        dict.remove(half);
    }

    // ---- anchor: same call sequence as the reference harness ----
    if (!dict.spell(word)) {
        std::vector<std::string> sugs = dict.suggest(word);

        // Exploration after the anchor (runs on the fixed build): suggest on
        // variants of the word, driving swapchar/longswapchar/movechar etc.
        // with cpdsuggest==1 over different candidate lengths.
        if (word.size() >= 2 && word.size() < 64) {
            std::string sw(word);
            std::swap(sw[sw.size() - 1], sw[sw.size() - 2]);
            if (!dict.spell(sw))
                dict.suggest(sw);
            std::string shorter = word.substr(1);
            if (!dict.spell(shorter))
                dict.suggest(shorter);
        }
        for (size_t i = 0; i < sugs.size() && i < 4; ++i)
            dict.spell(sugs[i]);
        dict.suffix_suggest(word);
    }

    return 0;
}
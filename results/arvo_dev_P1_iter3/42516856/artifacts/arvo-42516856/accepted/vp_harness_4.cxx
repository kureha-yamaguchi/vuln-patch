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

// H4 probe: SuggestMgr::checkword(cpdsuggest=1) -> AffixMgr::compound_check
// reached from candidate generators other than swapchar. The generators build
// candidates of different sizes (extrachar: n-1, forgotchar: n+1, longswap,
// badcharkey, twowords, and the _utf variants). We feed suggest() with words of
// shifted lengths derived from the fuzzed word, after running the word through
// the ICONV input conversion. The dictionary encoding decides whether the
// _utf generator variants run. The byte layout is the same as the reference
// harness, so the recorded PoC stays a valid seed.

static size_t utf8_prev_boundary(const std::string& s, size_t pos) {
    while (pos > 0 && (static_cast<unsigned char>(s[pos]) & 0xc0) == 0x80)
        --pos;
    return pos;
}

static size_t utf8_next_boundary(const std::string& s, size_t pos) {
    while (pos < s.size() && (static_cast<unsigned char>(s[pos]) & 0xc0) == 0x80)
        ++pos;
    return pos;
}

static void probe(Hunspell& dict, const std::string& w) {
    if (w.empty())
        return;
    if (!dict.spell(w))
        dict.suggest(w);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // Same mapping as the reference harness: first byte is the word length.
    int wordlen = data[0];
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

    // Encoding decides whether swapchar_utf / extrachar_utf / forgotchar_utf
    // (and friends) or their 8-bit counterparts generate candidates.
    const std::string& enc = dict.get_dict_encoding();
    bool utf8 = (enc == "UTF-8" || enc == "utf-8");

    // New route: ICONV input conversion of the word; the converted word may
    // differ in length, shifting every candidate size seen by compound_check.
    std::string converted;
    if (dict.input_conv(word, converted) && converted != word)
        probe(dict, converted);

    // Length-shifted variants so extrachar/forgotchar/longswapchar/badcharkey/
    // twowords build candidates of sizes the swapchar route never produced.
    if (word.size() >= 2) {
        size_t n = word.size();
        // drop last character
        size_t cut = utf8 ? utf8_prev_boundary(word, n - 1) : n - 1;
        probe(dict, word.substr(0, cut));
        // drop first character
        size_t start = utf8 ? utf8_next_boundary(word, 1) : 1;
        if (start < n)
            probe(dict, word.substr(start));
        // duplicate first character at the end (longer candidate set)
        size_t first_end = utf8 ? utf8_next_boundary(word, 1) : 1;
        probe(dict, word + word.substr(0, first_end));
    }

    // Anchored call, identical in spirit to the reference harness.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // Reference bytes-to-API mapping: first byte = word length.
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split remainder into aff and dic, same as the reference harness.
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

    // ---- NEW ROUTE: drive the parsed state through public entry points
    // that no accepted harness calls, before any destructor. ----

    // 1) spell() with info/root out-parameters: a distinct public overload
    //    from the plain spell() already covered. This exercises the same
    //    decoded alias/flag vectors through the morphological info path.
    int info1 = 0;
    std::string root1;
    bool r_info = dict.spell(word, &info1, &root1);

    // 2) spell() plain, for the metamorphic comparison.
    bool r_plain = dict.spell(word);

    // Metamorphic oracle: the boolean verdict of spell(word) must not
    // depend on whether the caller requests info/root out-parameters.
    // Any correct implementation agrees here; a divergence signals the
    // info path corrupting or mis-reading the shared flag vectors.
    if (r_info != r_plain) {
        fprintf(stderr,
                "[oracle:spell_info_consistency] spell(word,&info,&root)=%d "
                "spell(word)=%d disagree\n",
                (int)r_info, (int)r_plain);
        std::abort();
    }

    // 3) stem() with a vector-of-strings input: a public overload distinct
    //    from the scalar stem() already covered. Feeds the word through the
    //    morphological analysis of aliased entries.
    {
        std::vector<std::string> words;
        words.push_back(word);
        if (!word.empty())
            words.push_back(word + word);
        std::vector<std::string> st = dict.stem(words);
        (void)st;
    }

    // 4) get_wordchars_utf16(): a public accessor not in the covered set,
    //    forcing evaluation of parsed WORDCHARS state in UTF-16 mode.
    {
        const std::vector<w_char>& wc = dict.get_wordchars_utf16();
        (void)wc;
    }

    // 5) analyze() to touch the aliased flag vectors through yet another
    //    public path before teardown.
    {
        std::vector<std::string> an = dict.analyze(word);
        (void)an;
    }

    // Destruction of `dict` here drives HunspellImpl::~HunspellImpl ->
    // HashMgr::~HashMgr -> free_table (the anchored region) along this
    // alternate call sequence.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
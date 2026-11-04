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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size)
{
    const char* data = reinterpret_cast<const char*>(data_);

    if (size < 1)
        return 0;

    // Keep the reference harness's byte-to-API mapping so the recorded PoC
    // remains a valid seed: first byte = word length, then word, then the
    // remainder split into aff/dic.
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
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    // Construct the dictionary: this parses the .aff file, which drives the
    // aliasf / decode_flags path named in the crash report during loading.
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE: public entry points no accepted harness calls ----
    // Drive the loaded state through metadata / conversion accessors and
    // through add_dic (loading a second dictionary into the same HunspellImpl,
    // pushing another HashMgr onto m_HMgrs). This exercises the region via a
    // different public call sequence before destruction reaches HashMgr::~HashMgr.

    // Word-characters accessors (declared public; the non-arg utf16 variant).
    const std::vector<w_char>& wc16 = dict.get_wordchars_utf16();
    volatile size_t sink = wc16.size();
    (void)sink;

    const std::string& wch = dict.get_wordchars_cpp();
    volatile size_t sink2 = wch.size();
    (void)sink2;

    // TRY string and encoding accessors.
    const std::string& trystr = dict.get_try_string();
    volatile size_t sink3 = trystr.size();
    (void)sink3;

    const char* enc = dict.get_dic_encoding();
    (void)enc;

    // Input/output conversion entry points (public).
    std::string conv;
    if (dict.input_conv(word, conv)) {
        // If a conversion happened, run spell on the converted form too.
        dict.spell(conv);
    }

    // Load a SECOND dictionary into the same instance. This grows m_HMgrs and
    // creates an additional HashMgr whose destructor must also run cleanly at
    // teardown — a distinct path into the HashMgr::~HashMgr region.
    dict.add_dic("/tmp/test.dic");

    // Exercise the freshly added dictionary state.
    if (!dict.spell(word)) {
        std::vector<std::string> sugg = dict.suggest(word);
        (void)sugg;
    }

    // Also drive stem/analyze so decode paths run again against the merged
    // dictionaries before destruction.
    std::vector<std::string> st = dict.stem(word);
    (void)st;
    std::vector<std::string> an = dict.analyze(word);
    (void)an;

    // Destruction here walks HunspellImpl::~HunspellImpl -> each HashMgr in
    // m_HMgrs -> HashMgr::~HashMgr -> free_table, the crash-frame region,
    // now reached through the add_dic / accessor route.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
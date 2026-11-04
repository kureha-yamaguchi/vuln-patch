/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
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

// Keep the reference harness's byte-to-API mapping for the PoC EXACTLY:
//   first byte  = length of the "word" to spell-check
//   next N bytes= the word
//   remainder   = split in half -> .aff then .dic
// Then EXPLORE: drive the SAME parsed dictionary state through additional
// public entry points (analyze, stem, add_dic) before destruction, so on the
// fixed build the whole harness runs and the fuzzer explores the H8 route
// (FLAG num dic flags via load_tables / decode_flags without AF).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* idata, size_t isize) {
    const char* data = reinterpret_cast<const char*>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    // use first byte as len of following word to feed into the spell checking
    int wordlen = static_cast<signed char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // take the rest and split into two, to make aff and dic (same as reference)
    size_t affsize = size / 2;
    std::string affbuf(data, affsize);

    size_t dicsize = size - affsize;
    std::string dicbuf(data + affsize, dicsize);

    // Write exactly as the reference harness does so the PoC maps 1:1.
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(affbuf.data(), affbuf.size());
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(dicbuf.data(), dicbuf.size());
        dic.close();
    }

    // Construct the dictionary -> parses aff (FLAG num) and dic flags via
    // load_tables()/decode_flags(). This is the anchor whose destruction
    // exercises HashMgr::~HashMgr() / free_table() / free_flag().
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- EXPLORE around the anchor: drive the parsed state through sibling
    // --- public entry points that earlier harnesses in this set do not use
    // --- for this route, before destruction, so the fixed build explores them.

    // 1) spell / suggest (the reference path).
    if (!dict.spell(word)) {
        dict.suggest(word);
    }

    // 2) analyze + stem: these re-walk the same flag vectors (including any
    //    sentinel-bearing alias/dic flag entries) through different code.
    {
        std::vector<std::string> res = dict.analyze(word);
        (void)res;
        std::vector<std::string> st = dict.stem(word);
        (void)st;
    }

    // 3) add a second dictionary built from the SAME aff via add_dic.
    //    This constructs another HashMgr (another entry in m_HMgrs), which is
    //    destroyed in the ~HunspellImpl loop -- a distinct destruction route
    //    into the same region (H7-adjacent) while still anchored on H8 flags.
    if (dict.add_dic("/tmp/test.dic") == 0) {
        // Re-drive the same word so the newly loaded entries are referenced.
        if (!dict.spell(word)) {
            dict.suggest(word);
        }
        std::vector<std::string> res2 = dict.analyze(word);
        (void)res2;
    }

    // 4) runtime mutation entry points that build/replace flag vectors, so the
    //    ownership bookkeeping in free_table() is exercised on live entries.
    if (!word.empty()) {
        dict.add(word);
        std::string stripped;
        for (size_t i = 0; i < word.size(); ++i) {
            char c = word[i];
            if (c != '/')
                stripped.push_back(c);
        }
        if (!stripped.empty()) {
            dict.remove(stripped);
        }
    }

    // Destruction of 'dict' here exercises HashMgr::~HashMgr() /
    // HunspellImpl::~HunspellImpl() / Hunspell::~Hunspell() -- the crash frames.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
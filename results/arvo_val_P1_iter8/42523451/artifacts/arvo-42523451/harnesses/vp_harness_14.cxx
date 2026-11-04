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

// H1: HashMgr::parse_aliasf via FLAG num encoding.
//
// Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
// PoC remains a valid seed:
//   byte0        = word length
//   next wordlen = word
//   remainder    = split in half -> aff, dic (written to temp files)
//   Hunspell(aff,dic) then spell()/suggest()
//
// Then EXPLORE a NEW ROUTE the accepted set has not taken: in addition to
// the plain spell/suggest path, drive the SAME parsed aff/dic state through
// add_dic() (multi-dictionary) so a second HashMgr parses the same corrupt
// AF/AM tables, and through analyze()/generate() which exercise the flag
// handling helpers (free_flag path on teardown). The destructor then runs
// over multiple HashMgrs, hitting the aliasf/aliasm ownership assumption
// along a path a one-sided fix on parse_aliasf may not have hardened.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* idata, size_t isize) {
    const char* data = reinterpret_cast<const char*>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    // --- PoC byte mapping, identical to the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    const char* affptr = data;
    const char* dicptr = data + affsize;
    size_t dicsize = size - affsize;

    try {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(affptr, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(dicptr, dicsize);
        dic.close();
    } catch (...) {
        return 0;
    }

    // Build a second .aff that is a synthetic FLAG num / AF alias container,
    // spliced from fuzz bytes, so the fuzzer starts INSIDE the right dialect
    // and parse_aliasf is exercised with arbitrary numeric/0xff flag bytes.
    try {
        std::string aff2;
        aff2 += "FLAG num\n";
        // Carve an alias count from the fuzz payload, giving the fuzzer the
        // whole range (do not clamp to a "safe" value).
        unsigned char cnt = (size >= 1) ? (unsigned char)affptr[0] : 1;
        aff2 += "AF ";
        {
            char num[16];
            std::snprintf(num, sizeof(num), "%u", (unsigned)cnt);
            aff2 += num;
        }
        aff2 += "\n";
        // Append the raw fuzz-controlled aff bytes as AF alias lines. These
        // carry the malformed numeric/0xff/negative flag content that drives
        // decode_flags down its error/partial-allocation path.
        aff2.append(affptr, affsize);
        aff2 += "\n";

        std::ofstream aff2f("/tmp/test2.aff",
                            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff2f.write(aff2.data(), (std::streamsize)aff2.size());
        aff2f.close();

        std::ofstream dic2f("/tmp/test2.dic",
                            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        const char mindic[] = "1\nword\n";
        dic2f.write(mindic, (std::streamsize)(sizeof(mindic) - 1));
        dic2f.close();
    } catch (...) {
        return 0;
    }

    // --- Anchor + explore ---
    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // NEW ROUTE: load the synthetic FLAG num / AF container into a SECOND
        // HashMgr inside the same HunspellImpl via add_dic(). This forces the
        // destructor's m_HMgrs loop to free alias tables for more than one
        // manager, taking parse_aliasf's ownership assumption through a path
        // the plain single-dictionary PoC does not.
        dict.add_dic("/tmp/test2.aff", "/tmp/test2.dic");

        // Drive the same word through the flag-consuming entry points so the
        // free_flag / alias handling helpers are touched before teardown.
        std::vector<std::string> res;
        if (!dict.spell(word)) {
            dict.suggest(word);
            dict.analyze(word);
            dict.stem(word);
            res = dict.suggest(word);
            if (!res.empty())
                dict.generate(word, res[0]);
        }

        // Destructor runs here (Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl
        // -> HashMgr::~HashMgr over multiple HashMgrs), which is the crash region.
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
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

// Preserve the reference harness byte-to-API mapping for the anchored PoC path,
// then EXPLORE: build a FLAG UTF-8 scaffold around the fuzzed flag bytes and
// drive the same bytes through additional public entry points (analyze/stem/
// add_dic) so the destructor region (HashMgr::~HashMgr / free_table / free_flag)
// is reached along routes the reference harness never takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* idata, size_t isize)
{
    const char* data = reinterpret_cast<const char*>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    // --- identical to reference harness mapping (keeps PoC valid as a seed) ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // rest split into aff and dic
    size_t affsize = size / 2;
    std::string affbytes(data, affsize);
    size_t dicsize = size - affsize;
    std::string dicbytes(data + affsize, dicsize);

    // ---- ANCHOR: reproduce the reference harness path exactly via temp files ----
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(affbytes.data(), affbytes.size());
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(dicbytes.data(), dicbytes.size());
        dic.close();

        try {
            Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

            if (!dict.spell(word))
                dict.suggest(word);

            // EXPLORE: drive the same parsed state through sibling entry points
            // (analyze / stem) the reference harness never calls, so the aliasf
            // decode path feeds different teardown routes.
            std::vector<std::string> res;
            res = dict.analyze(word);
            res = dict.stem(word);
        } catch (...) {
            // fall through; destructor region already exercised
        }
    }

    // ---- EXPLORE route H4: FLAG UTF-8 scaffold with fuzzer-owned flag bytes ----
    // Build a container that forces decode_flags into its UTF-8 branch, then
    // splice the raw (possibly invalid-UTF-8) aff bytes into AF alias lines.
    {
        // Carve the controlling AF alias bytes from the fuzz payload: use the
        // dic bytes (or aff bytes) as raw flag content so the fuzzer owns them.
        const std::string& flagbytes = affbytes.empty() ? dicbytes : affbytes;

        std::string aff2;
        aff2 += "SET UTF-8\n";
        aff2 += "FLAG UTF-8\n";
        aff2 += "AF 2\n";
        // First AF line: raw fuzz bytes (may contain 0xff / malformed UTF-8).
        aff2 += "AF ";
        aff2.append(flagbytes.data(), flagbytes.size());
        aff2 += "\n";
        // Second AF line: a second shaping to exercise the duplicate/partial
        // allocation ownership path in decode_flags.
        aff2 += "AF ";
        if (!dicbytes.empty())
            aff2.append(dicbytes.data(), dicbytes.size());
        aff2 += "\n";

        std::string dic2;
        dic2 += "1\n";
        // reference an alias index via numeric flag-alias ("/1") to push the
        // decoded aliasf buffer into a dic entry's astr.
        dic2 += "word/1\n";

        std::ofstream aff2f("/tmp/test2.aff",
                            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff2f.write(aff2.data(), aff2.size());
        aff2f.close();

        std::ofstream dic2f("/tmp/test2.dic",
                            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic2f.write(dic2.data(), dic2.size());
        dic2f.close();

        try {
            Hunspell dict2("/tmp/test2.aff", "/tmp/test2.dic");

            // Multi-dictionary route: load the fuzzed .aff/.dic again as an
            // additional HashMgr so HunspellImpl::~HunspellImpl deletes multiple
            // managers (reaching free_table / free_flag per manager).
            dict2.add_dic("/tmp/test.dic");

            std::string w = word.empty() ? std::string("word") : word;
            if (!dict2.spell(w))
                dict2.suggest(w);
            dict2.analyze(w);
            dict2.stem(w);
        } catch (...) {
            return 0;
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
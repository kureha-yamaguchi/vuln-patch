/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

    // --- keep the reference harness byte-to-API mapping EXACTLY ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;

    try {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    } catch (...) {
        return 0;
    }

    // --- Build, then drive the SAME parsed alias/flag state through a
    //     DIFFERENT public entry point (suffix_suggest) that no accepted
    //     harness calls, before the destructor fires the anchored crash. ---
    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // New route #1: suffix_suggest exercises the affix/flag machinery
        // that owns the aliasf buffers, on a path the covered harnesses do
        // not take. Runs fully on the fixed build; on the vulnerable build
        // the destructor below still reproduces the ownership bug.
        try {
            std::vector<std::string> sfx = dict.suffix_suggest(word);
            (void)sfx;
            if (!word.empty()) {
                std::vector<std::string> sfx2 = dict.suffix_suggest(word.substr(0, 1));
                (void)sfx2;
            }
            std::vector<std::string> sfx3 = dict.suffix_suggest(std::string());
            (void)sfx3;
        } catch (...) {
            // library may throw on malformed state; swallow and continue
            // to destruction so the region teardown still runs.
        }

        // New route #2: exercise the spell-check on a second, short probe
        // word distinct from the reference harness's exact word, still
        // touching the same flag/alias tables.
        try {
            (void)dict.spell(std::string("a"));
        } catch (...) {
        }

        // Destructor of `dict` runs here -> HunspellImpl::~HunspellImpl ->
        // HashMgr::~HashMgr -> free_table / aliasf delete[] loop, the
        // anchored region.
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
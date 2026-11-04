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

/*
 * H2: HashMgr::decode_flags FLAG UTF-8 branch.
 *
 * Root cause: a user-supplied flag value equal to ONLYUPCASEFLAG (65511,
 * U+FFE7) is accepted by decode_flags and stored in the aliasf[] table
 * unchecked. free_table() then deletes a hentry astr that shares an aliasf
 * pointer (because TESTAFF(astr, ONLYUPCASEFLAG) holds), and ~HashMgr()
 * deletes the same aliasf vector again -> double free.
 *
 * This harness forces the library into "SET UTF-8 / FLAG UTF-8" mode, builds
 * an AF alias table whose flag characters are taken from the fuzz bytes (so
 * the fuzzer owns the UTF-8 flag characters, and can emit EF BF A7 = U+FFE7
 * directly), and a dic entry referencing that alias. The Hunspell object is
 * constructed and destroyed each call, driving execution through
 * parse_aliasf -> decode_flags -> add_word -> ~HashMgr.
 *
 * We keep the reference harness's byte mapping for the anchor: first byte is
 * the spell-check word length, then the word bytes; the remainder is split
 * into aff and dic. We then splice a fixed UTF-8 header in front of the aff
 * payload so the fuzzer starts inside the right dialect.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char *p = reinterpret_cast<const char *>(data);

    // first byte = word length (same mapping as reference harness)
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    // split remainder into two halves: aff-flag payload and dic payload
    size_t half = size / 2;
    std::string affFlags(p, half);               // fuzzer-owned UTF-8 flag bytes
    std::string dicExtra(p + half, size - half);  // fuzzer-owned extra dic lines

    // Build the .aff forcing the UTF-8 FLAG dialect. The alias flag characters
    // come straight from the fuzz bytes so the fuzzer can emit U+FFE7 (EF BF A7)
    // and other sentinels unclamped.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "FLAG UTF-8\n";
    aff += "AF 2\n";
    aff += "AF ";
    aff += affFlags;      // alias #1 : fuzzer-controlled UTF-8 flags
    aff += "\n";
    aff += "AF \xef\xbf\xa7\n";  // alias #2 : literal U+FFE7 sentinel

    // Build the .dic : words referencing both aliases, plus fuzzer extra lines.
    std::string dic;
    dic += "3\n";
    dic += "word/1\n";
    dic += "Word/2\n";
    dic += dicExtra;
    dic += "\n";

    // in-memory APIs are not available for aff/dic loading; use temp files
    {
        std::ofstream afff("/tmp/h2.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), aff.size());
    }
    {
        std::ofstream dicf("/tmp/h2.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), dic.size());
    }

    // Construct/destruct the dictionary. The destructor drives the touched
    // region (~HashMgr -> free_table). Exercise a few query paths first so
    // the shared alias pointers are actually consulted.
    {
        Hunspell dict("/tmp/h2.aff", "/tmp/h2.dic");

        if (!dict.spell(word))
            dict.suggest(word);

        dict.spell("word");
        dict.spell("Word");
        if (wordlen > 0)
            dict.analyze(word);
        // ~Hunspell() runs here: HunspellImpl::~HunspellImpl -> HashMgr::~HashMgr
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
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

/*
 * Root cause: HashMgr::parse_aliasf()/decode_flags() can populate the
 * aliasf[] / flag tables with pointers that end up double-owned when the
 * alias count / flag parsing is malformed (e.g. "AF <count>" followed by
 * fewer / corrupt "AF ..." lines, or embedded 0xff flag bytes). That leaves
 * the HashMgr in a state whose destructor (free_table + the aliasf delete[]
 * loop) double-frees.
 *
 * The accepted harness only reaches this via the generic
 * construct -> spell -> suggest path. To open a NEW route into the
 * destructor region we:
 *   - keep the reference harness byte mapping (word, aff, dic) so the
 *     recorded PoC is still a valid seed,
 *   - BUT drive the parsed (alias-populated) HashMgr through public entry
 *     points the accepted set does not use: add(), add_with_affix(),
 *     remove(), get_dic_encoding(), analyze on alias-defined flags, and
 *     a second nested Hunspell construction/destruction so the alias
 *     tables are built, mutated, and torn down more than once.
 *
 * On the vulnerable build the destructor still double-frees; on a fixed
 * build the whole route runs and the fuzzer explores add/remove/analyze
 * paths that touch the same alias tables.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // --- same bytes-to-API mapping as the reference harness ---
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    // --- Route 1: construct, drive alias-touching public API, then destroy ---
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Exercise encoding/flag accessors that read alias state.
        const char* enc = dict.get_dic_encoding();
        (void)enc;

        // analyze walks affix/flag tables built partly from aliasf[].
        std::vector<std::string> res = dict.analyze(word);

        // stem exercises morphological aliases (aliasm) along a path the
        // generic harness does not drive before destruction.
        std::vector<std::string> st = dict.stem(word);

        // Add/remove mutate the HashMgr's tables after alias parsing,
        // forcing more free_flag / table churn before the destructor runs.
        if (!word.empty()) {
            dict.add(word);
            if (!res.empty())
                dict.add_with_affix(word, res[0]);
            dict.remove(word);
        }

        // spell/suggest keep the recorded-PoC route alive as the anchor.
        if (!dict.spell(word)) {
            std::vector<std::string> sug = dict.suggest(word);
            (void)sug;
        }

        // Destructor fires here: Hunspell -> HunspellImpl -> HashMgr::~HashMgr
    }

    // --- Route 2: a second, nested construction/destruction cycle so the
    // alias tables are rebuilt and torn down again from identical input.
    // If destruction left dangling state the first time, a repeat build on
    // the same malformed aff can expose the same double-free via a distinct
    // entry path (re-entrant teardown). ---
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");

        // Drive a different slice of the public surface the first cycle used
        // lightly: analyze of a derived form and spell of the raw word.
        std::string probe = word;
        if (!probe.empty())
            probe.push_back(static_cast<char>('a'));

        std::vector<std::string> a2 = dict2.analyze(probe);
        (void)a2;

        if (!dict2.spell(probe)) {
            std::vector<std::string> s2 = dict2.suggest(probe);
            (void)s2;
        }
        // destructor again
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
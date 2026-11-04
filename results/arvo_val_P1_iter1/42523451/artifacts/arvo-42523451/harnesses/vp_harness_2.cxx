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
 * Root-cause probe for the HashMgr::~HashMgr() double-free.
 *
 * Observed crash: parse_aliasf() -> decode_flags() fails mid-parse while the
 * aliasf[] vector already holds entries that point at (partially) shared or
 * already-freed flag arrays.  When the Hunspell object is later destroyed,
 * HashMgr::~HashMgr() -> free_table() plus the aliasf/aliasm delete[] loops
 * walk that corrupted ownership state and free the same pointer twice.
 *
 * The underlying assumption violated: every pointer stored in the HashMgr
 * tables / alias vectors is uniquely owned and freed exactly once.  A sibling
 * is any other .aff construct (AM alias table, flag tables, utf8 tables) that
 * leaves the same kind of duplicated / dangling ownership before teardown.
 *
 * Strategy:
 *   - EXPLORE first: build the aff/dic from the fuzzed bytes, construct a
 *     Hunspell and drive several public query entry points (spell/suggest/
 *     analyze/stem/add/remove) so that lazy table building and alias decoding
 *     run along multiple paths BEFORE the destructor anchor fires.
 *   - Then let the object go out of scope, driving ~Hunspell -> ~HunspellImpl
 *     -> ~HashMgr -> free_table() (the anchored crash site).
 *   - A second independent Hunspell over the same files exercises re-entrant
 *     construction/teardown, another way to surface duplicated ownership.
 *
 * Bytes-to-API mapping is kept identical to the reference harness so the
 * recorded PoC remains a valid seed.
 */

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* idata, size_t size) {
    const char* data = reinterpret_cast<const char*>(idata);

    if (size < 1)
        return 0;

    // Same carving as the reference harness: first byte = word length.
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split remainder into aff + dic halves (identical to reference).
    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // ---- EXPLORE: drive many public entry points before the destructor anchor.
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Force alias/flag table usage along several code paths.  These all
        // go through the same HashMgr state that the destructor later frees.
        std::vector<std::string> probes;
        probes.push_back(word);
        probes.push_back(word + word);           // longer/compound-ish
        if (!word.empty())
            probes.push_back(word.substr(0, word.size() / 2));
        probes.push_back(std::string("a"));
        probes.push_back(std::string(""));

        for (size_t i = 0; i < probes.size(); ++i) {
            const std::string& w = probes[i];

            // spell() triggers lazy dictionary/flag table build.
            bool ok = dict.spell(w);

            // Query transforms that walk the flag/alias tables.
            std::vector<std::string> sug = dict.suggest(w);
            std::vector<std::string> ana = dict.analyze(w);
            std::vector<std::string> stm = dict.stem(w);

            // morphological analysis over the stem list too.
            if (!stm.empty())
                dict.stem(stm);

            // Mutate the hash table at runtime: add then remove the same
            // word.  This exercises HashMgr insertion/removal ownership,
            // the same pointers free_table() walks at teardown -- a strong
            // place for duplicated-ownership siblings to show.
            if (!w.empty()) {
                dict.add(w);
                // After add, re-query so any shared alias pointers are touched.
                dict.spell(w);
                dict.remove(w);
                dict.spell(w);
            }

            // Oracle: add_with_affix referencing an existing example word.
            if (ok && !w.empty() && probes.size() > 1)
                dict.add_with_affix(w, probes[0]);
        }

        // get_dic_encoding / wordchars walk persistent HashMgr-owned state.
        const char* enc = dict.get_dic_encoding();
        if (enc) {
            // touch the string so the read is not optimised away.
            volatile size_t l = std::strlen(enc);
            (void)l;
        }
        const std::vector<w_char>& wc = dict.get_wordchars_utf16();
        (void)wc;

        // ---- ANCHOR: dict goes out of scope here.
        // ~Hunspell -> ~HunspellImpl -> ~HashMgr -> free_table()
        // (the reported double-free site).
    }

    // ---- Re-entrant teardown: a second object over identical inputs.
    // Reconstructing and destroying again stresses the same alias/flag
    // ownership path a second time (double-free / use-after-free siblings
    // that only appear on repeat construction).
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        dict2.spell(word);
        dict2.suggest(word);
        // destructor anchor again on scope exit.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
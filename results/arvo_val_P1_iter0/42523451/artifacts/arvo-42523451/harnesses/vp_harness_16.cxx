/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Write a buffer to a path, matching the reference harness's file-based setup.
static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size) {
    if (size < 1)
        return 0;

    // --- SAME bytes-to-API mapping as the reference harness ---
    const char* data = reinterpret_cast<const char*>(data_in);

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    // Two independent copies of the aff/dic pair so each Hunspell instance
    // owns distinct backing files; this keeps per-instance parsing honest.
    write_file("/tmp/test_a.aff", data, affsize);
    write_file("/tmp/test_a.dic", data + affsize, dicsize);
    write_file("/tmp/test_b.aff", data, affsize);
    write_file("/tmp/test_b.dic", data + affsize, dicsize);

    // --- Divergent path 1: exercise analysis/stem entry points, not just
    //     spell/suggest, so the HashMgr destructor is reached after a
    //     different call sequence over the same parsed alias state. ---
    bool spell_a = false;
    {
        Hunspell dict("/tmp/test_a.aff", "/tmp/test_a.dic");

        spell_a = dict.spell(word);

        // Drive the parsed alias tables through other public modes.
        std::vector<std::string> sug = dict.suggest(word);
        std::vector<std::string> ana = dict.analyze(word);
        std::vector<std::string> stm = dict.stem(word);

        // Re-entrant mutation of the hash table before teardown: add() and
        // remove() touch the same structures that the destructor frees.
        if (!word.empty()) {
            dict.add(word);
            // query again so the freshly-added entry participates
            (void)dict.spell(word);
            dict.remove(word);
        }

        // Feed each analysis/stem result back as a spell query, exercising
        // any alias-flag-derived strings before the destructor runs.
        for (size_t i = 0; i < ana.size() && i < 8; ++i)
            (void)dict.spell(ana[i]);
        for (size_t i = 0; i < stm.size() && i < 8; ++i)
            (void)dict.spell(stm[i]);

        // ~Hunspell -> ~HunspellImpl -> ~HashMgr -> free_table() happens here
        // along this analyze/stem/add/remove-first ordering.
    }

    // --- Divergent path 2: a fresh instance from identical bytes, used only
    //     for a determinism oracle. Two correct parses of the same dictionary
    //     must agree on spell() for the same word. ---
    bool spell_b = false;
    {
        Hunspell dict("/tmp/test_b.aff", "/tmp/test_b.dic");
        spell_b = dict.spell(word);
        (void)dict.suggest(word);
        // destructor runs here too
    }

    // [oracle:spell-determinism] Any correct implementation must produce the
    // same spell() verdict for the same (aff,dic,word) triple across two
    // independently constructed instances. A fix that leaves alias parsing in
    // an inconsistent state (e.g. silently dropping/aliasing flag arrays to
    // dodge the double-free) can make these disagree.
    if (spell_a != spell_b) {
        fprintf(stderr,
                "[oracle:spell-determinism] spell() disagreed across identical "
                "dictionaries: a=%d b=%d\n",
                (int)spell_a, (int)spell_b);
        std::abort();
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
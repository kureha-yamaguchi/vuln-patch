/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// Write a buffer to a path.
static void write_file(const char* path, const char* data, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(data, static_cast<std::streamsize>(len));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* bytes, size_t size) {
    // Keep the reference harness's bytes->API mapping so the recorded PoC
    // remains a valid seed: first byte = word length, then word, then the
    // remainder split into aff + dic.
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(bytes);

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

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // --- Path A: construct, exercise several public modes, then destroy. ---
    // This drives the (possibly corrupt) alias-flag tables built by
    // parse_aliasf/decode_flags through more code before ~HashMgr runs.
    bool spellA = false;
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        spellA = dict.spell(word);
        if (!spellA) {
            dict.suggest(word);
        }

        // Exercise sibling entry points that also walk the flag/alias tables.
        dict.analyze(word);
        dict.stem(word);

        // Re-entrant use: add a word (mutates hash table state) then
        // re-query, so free_table() at teardown walks a table that was
        // modified after the malformed alias parse.
        dict.add(word);
        dict.spell(word);

        // dict destroyed here -> HunspellImpl::~HunspellImpl ->
        //   delete m_HMgrs[i] -> HashMgr::~HashMgr -> free_table()
    }

    // --- Path B: a second independent instance over the SAME dictionary. ---
    // Different destruction timing / fresh parse of the same malformed aliasf;
    // also lets us compare results across equivalent instances.
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");

        bool spellB = dict2.spell(word);

        // Metamorphic oracle: two freshly-constructed checkers built from the
        // identical aff/dic files, queried with the identical word *before any
        // mutation*, must agree. spellA was taken before add() above, so it is
        // the pre-mutation verdict and directly comparable to spellB.
        if (spellA != spellB) {
            fprintf(stderr,
                    "[oracle:spell-determinism] same aff/dic + same word gave "
                    "different spell() results across instances (%d vs %d)\n",
                    static_cast<int>(spellA), static_cast<int>(spellB));
            std::abort();
        }

        if (!spellB)
            dict2.suggest(word);

        dict2.analyze(word);
        dict2.stem(word);

        // dict2 destroyed here -> second trip through ~HashMgr/free_table
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
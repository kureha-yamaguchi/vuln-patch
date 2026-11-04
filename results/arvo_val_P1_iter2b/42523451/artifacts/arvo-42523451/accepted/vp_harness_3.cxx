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

// Open a new route into the HashMgr/HunspellImpl/Hunspell destructor region.
//
// Root cause: parse_aliasf()/decode_flags() can, on a malformed AF (alias flag)
// table, leave aliasf[] / the hash flag tables in an inconsistent state so that
// ~HashMgr -> free_table()/free_flag() double-frees.  The reference harness
// reaches ~HashMgr only via one short-lived Hunspell and drives spell()/suggest().
//
// This harness keeps the same bytes->files mapping (so the recorded PoC remains a
// valid seed) but diverges in how it drives the parsed alias state into teardown:
//   * it builds TWO independent Hunspell objects over the same .aff/.dic,
//     so the alias-table parse + ~HashMgr teardown runs twice and nests
//     destruction ordering the single-object reference harness never exercises;
//   * it calls get_dic_encoding() + stem() + add_with_affix() (entry points that
//     touch the alias/affix flag tables) before letting the objects destruct;
//   * it adds a metamorphic oracle: two identical constructions must agree on
//     spell() for the probe word -- a correct parser is deterministic, so a
//     disagreement means the alias/flag tables were corrupted during parse.

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    const char* data = reinterpret_cast<const char*>(data_);

    if (size < 1)
        return 0;

    // --- same byte carving as the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // --- first construction: anchor path (parses AF alias table) ---
    bool r1_valid = false;
    bool r1 = false;
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Touch alias/encoding-related entry points the reference harness skips.
        const char* enc = dict.get_dic_encoding();
        (void)enc;

        // Drive the parsed flag/alias state through stem() and affixed add,
        // which consult the (possibly corrupted) flag tables.
        std::vector<std::string> st = dict.stem(word);
        (void)st;

        if (!word.empty()) {
            // add_with_affix uses the loaded flag/alias machinery
            dict.add_with_affix(word, word);
        }

        r1 = dict.spell(word);
        r1_valid = true;
        // ~Hunspell -> ~HunspellImpl -> ~HashMgr runs here (route #1)
    }

    // --- second, independent construction over the SAME aff/dic ---
    // Re-running parse_aliasf()/decode_flags() and then ~HashMgr a second time
    // exercises teardown of a freshly-parsed-but-possibly-corrupt alias table
    // in a nesting the single-object reference harness never produces.
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");

        bool r2 = dict2.spell(word);

        // metamorphic oracle: identical inputs, identical construction =>
        // a correct, deterministic parser must yield the same verdict.
        if (r1_valid && r2 != r1) {
            fprintf(stderr,
                    "[oracle:alias-nondeterministic] spell() disagreed between "
                    "two identical constructions (%d vs %d)\n",
                    (int)r1, (int)r2);
            std::abort();
        }

        if (!dict2.spell(word))
            dict2.suggest(word);

        // ~Hunspell runs here (route #2 into ~HashMgr teardown)
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
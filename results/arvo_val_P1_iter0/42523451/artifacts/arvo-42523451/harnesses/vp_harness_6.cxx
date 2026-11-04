/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the HashMgr::~HashMgr double-free.
 *
 * Root cause (from the crash report): HashMgr::parse_aliasf() builds the
 * aliasf[] table and HashMgr::decode_flags() can store the SAME pointer in
 * more than one slot (or leave a slot aliasing table[] storage) when the
 * alias-flag definitions are malformed (negative counts, bogus flag bytes,
 * duplicated AF lines, FLAG num mode interacting badly with high bytes).
 * When ~HashMgr runs, free_table() frees the hash buckets and then the
 * aliasf[] loop delete[]s the same block again -> double-free.
 *
 * The reference harness only ever constructs ONE Hunspell and lets it be
 * destroyed once. To probe the SAME root cause along a path the fix did not
 * harden we:
 *   - keep the exact bytes->(word,aff,dic) mapping of the reference harness
 *     so the recorded PoC stays a valid seed;
 *   - construct/destruct the dictionary MULTIPLE times (re-entrant parse +
 *     teardown), which re-exercises parse_aliasf / decode_flags / ~HashMgr
 *     repeatedly for the same malformed AF table;
 *   - drive extra public API (spell/suggest/analyze/stem/add) between
 *     construction and destruction so the alias tables are actually walked
 *     before the destructor frees them.
 *
 * No PoC bytes are hard-coded; everything comes from the fuzzer input.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // --- same bytes->API mapping as the reference harness ---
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

    // Exercise the full construct -> use -> destruct cycle repeatedly.
    // Each iteration reparses the malformed AF alias tables and then runs
    // ~HashMgr. If decode_flags/parse_aliasf produce aliasing pointers, the
    // double-free (or a use-after-free on reuse) surfaces here, along a path
    // the generic single-shot reference harness never drives.
    for (int iter = 0; iter < 2; ++iter) {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Walk the alias/flag tables before destruction so decode_flags state
        // is actually consumed (not optimised away) prior to free.
        if (!dict.spell(word))
            dict.suggest(word);

        // analyze/stem traverse morphological alias tables (aliasm) and the
        // flag alias tables (aliasf) built by parse_aliasf.
        std::vector<std::string> res;
        res = dict.analyze(word);
        res = dict.stem(word);

        // add/remove touch the hash table that free_table() later frees; doing
        // this after the malformed alias parse stresses the shared storage.
        dict.add(word);
        if (!word.empty())
            dict.remove(word);

        // A metamorphic sanity relation that any correct implementation must
        // satisfy: adding a word then spell-checking it must report present.
        dict.add("fuzzcanary");
        bool present = dict.spell("fuzzcanary");
        if (!present) {
            // Only report if the engine claims a freshly added word is absent;
            // this is a behavioural invariant independent of dictionary content.
            fprintf(stderr, "[oracle:add-then-spell] word added but reported absent\n");
            std::abort();
        }

        // Explicit scope end -> ~Hunspell -> ~HunspellImpl -> ~HashMgr.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
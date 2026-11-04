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
 * Root cause under analysis:
 *   HashMgr::parse_aliasf() -> decode_flags() can, on malformed AF (alias flag)
 *   definitions with negative / overflowing counts and raw high bytes, store a
 *   pointer into aliasf[] (and/or the flag table) that later gets freed twice in
 *   HashMgr::~HashMgr() via free_table()/free_flag().
 *
 * The reference harness builds /tmp/test.aff, /tmp/test.dic from the input and
 * constructs a Hunspell object (whose destructor is the crash site).  We keep
 * that exact bytes-to-file mapping so the recorded PoC remains a valid seed.
 *
 * To add NEW evidence we diverge BEFORE the destructor runs:
 *   - exercise several public query entry points on the parsed dictionary
 *     (analyze, stem, suggest, add/remove, spell) so coverage of the parsing /
 *     flag-table machinery is reached along call paths the generic harness does
 *     not take;
 *   - construct a SECOND Hunspell on the same files and run queries, so a
 *     double-parse of the same malformed AF aliases is exercised (re-entrant use
 *     of the same flag-decoding root cause);
 *   - add a tagged metamorphic oracle: spell() must be deterministic across two
 *     independently constructed dictionaries built from identical files.
 *
 * All of this runs before the Hunspell destructors fire; on the vulnerable build
 * the destructor double-free still triggers, but along these extra paths the
 * stack into the fault differs, and on a fixed build the oracle keeps probing.
 */

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *idata, size_t isize) {
    const char* data = reinterpret_cast<const char*>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    // Same carving as the reference harness: first byte = word length.
    int wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    write_file("/tmp/test.word", data, wordlen);

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // ---- EXPLORE: drive the parsed state through many entry points first. ----
    bool spell1 = false;
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Various accessors / parsers that touch the flag + alias machinery.
        (void)dict.get_dict_encoding();
        (void)dict.get_wordchars_utf16(); // correct: no-arg accessor

        spell1 = dict.spell(word);
        if (!spell1) {
            std::vector<std::string> sug = dict.suggest(word);
            (void)sug;
        }

        // Morphological / stem paths exercise alias flag / morph alias tables.
        {
            std::vector<std::string> st = dict.stem(word);
            (void)st;
        }
        {
            std::vector<std::string> an = dict.analyze(word);
            (void)an;
        }
        {
            std::vector<std::string> gen = dict.generate(word, word);
            (void)gen;
        }

        // Dynamic add/remove: these re-touch the hash table / flag storage and
        // can free_flag()/free_table() internally, a sibling of the crash path.
        if (!word.empty()) {
            (void)dict.add(word);
            (void)dict.spell(word);
            (void)dict.remove(word);
        }

        // dict destructed here -> HashMgr::~HashMgr() (the anchored crash site).
    }

    // ---- Re-entrant second construction on identical files. ----
    bool spell2 = false;
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        spell2 = dict2.spell(word);
        if (!spell2) {
            std::vector<std::string> sug = dict2.suggest(word);
            (void)sug;
        }
        // dict2 destructed here -> second independent pass through ~HashMgr().
    }

    // ---- Metamorphic oracle: two dictionaries from identical inputs must
    //      agree on spell(). Any disagreement means parse state leaked or the
    //      flag tables were corrupted (the same root cause, observed without a
    //      sanitizer crash). ----
    if (spell1 != spell2) {
        fprintf(stderr,
                "[oracle:spell-determinism] spell() disagreed across identical "
                "dictionaries: %d vs %d\n",
                (int)spell1, (int)spell2);
        std::abort();
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
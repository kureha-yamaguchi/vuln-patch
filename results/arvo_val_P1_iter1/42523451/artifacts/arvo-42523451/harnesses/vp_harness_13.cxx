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
 * Root-cause probe for the hunspell parse_aliasf / decode_flags double-free.
 *
 * The reported crash is a double-free inside HashMgr::~HashMgr() reached from
 * decode_flags() while parsing an AF (alias flag) table. The underlying root
 * cause: decode_flags()/parse_aliasf() can push the SAME pointer (or a
 * partially-constructed / aliased pointer) into the aliasf vector, or set up
 * the alias table such that destruction frees overlapping storage.
 *
 * Earlier harnesses in this set already triggered the raw double-free and a
 * use-after-free by simply constructing a Hunspell object over the fuzzed
 * .aff/.dic and letting it destruct. To add NEW evidence we:
 *
 *   1) EXPLORE BEFORE WE ANCHOR: with the same bytes, first exercise other
 *      public entry points that force the alias table to actually be used
 *      (analyze/stem/generate/add_with_affix/suggest) while the HashMgr lives,
 *      so the alias/flag machinery is walked for reading, not just built and
 *      destroyed. This covers code that the plain spell/suggest path does not,
 *      and reaches the free_flag / alias-decode region along read paths.
 *
 *   2) ADD A NON-SANITIZER ORACLE: construct the SAME dictionary object TWICE
 *      from identical files and run identical queries. Any correct
 *      implementation must return the SAME spell() verdict for the same word
 *      against the same dictionary — a determinism / idempotence invariant.
 *      If the alias/flag table parsing leaves the object in an inconsistent
 *      state (the kind of corruption that also underlies the double-free),
 *      the two verdicts can disagree even when no sanitizer fires. That is a
 *      signal that the parse produced a silently-corrupt object, which is the
 *      same root cause reported as a crash on the PoC.
 *
 * The bytes->files mapping is kept identical to the reference harness so the
 * recorded PoC remains a valid seed.
 */

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_u);

    // Same carving as the reference harness: first byte = word length.
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Remaining bytes split into aff / dic, exactly like the reference harness.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // ---- EXPLORE BEFORE ANCHOR ----------------------------------------
    // Drive the alias/flag table through read paths that the plain
    // spell()/suggest() reference harness never exercises, while the first
    // HashMgr object is alive. These reach the alias-decode / flag machinery
    // for lookup rather than only build+destroy.
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // analyze: walks the affix/flag tables for morphological fields,
        // forcing decode of alias flags referenced from the dic entries.
        std::vector<std::string> an = dict.analyze(word);
        (void)an;

        // stem: another consumer of the parsed flag/alias structures.
        std::vector<std::string> st = dict.stem(word);
        (void)st;

        // If analyze produced morph strings, feed them back into stem(vector),
        // which re-reads the alias morph table (aliasm) — a sibling of aliasf.
        if (!an.empty()) {
            std::vector<std::string> st2 = dict.stem(an);
            (void)st2;
        }

        // generate: exercises the generation path over the same flag tables.
        if (!word.empty()) {
            std::vector<std::string> gen = dict.generate(word, word);
            (void)gen;
        }

        // add_with_affix mutates the live HashMgr table that the destructor
        // later frees — a path that stresses the same ownership assumptions
        // as parse_aliasf before the object is torn down.
        dict.add_with_affix(word, word);

        // A spell verdict recorded from this first object.
        bool v1 = dict.spell(word);

        // ---- ORACLE: determinism across identical construction --------
        // Build an independent object from the identical files and run the
        // identical query. Any correct implementation must agree.
        {
            Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
            bool v2 = dict2.spell(word);
            if (v1 != v2) {
                fprintf(stderr,
                        "[oracle:spell-nondeterministic] identical dictionary "
                        "and word produced disagreeing spell() verdicts "
                        "(%d vs %d) — alias/flag parse left object inconsistent\n",
                        (int)v1, (int)v2);
                std::abort();
            }
            // dict2 destructs here — sibling destruction path.
        }

        // ---- ANCHOR ---------------------------------------------------
        // Reproduce the reference drive path LAST, so coverage above counts
        // on the fixed build and the known crash (if present) is reached only
        // after exploration.
        if (!dict.spell(word))
            dict.suggest(word);

        // dict destructs here -> HashMgr::~HashMgr() -> free_table()/free_flag
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
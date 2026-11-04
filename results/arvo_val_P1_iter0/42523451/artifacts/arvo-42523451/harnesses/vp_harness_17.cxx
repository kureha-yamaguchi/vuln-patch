/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the hunspell parse_aliasf / decode_flags /
 * ~HashMgr double-free root cause.
 *
 * Reference harness builds one Hunspell from aff/dic and calls spell/suggest,
 * reaching ~HashMgr on teardown (the original crash path).  Here we keep the
 * exact same bytes-to-API mapping (first byte = word length, then word, then
 * split remainder into aff and dic) so the recorded PoC is a valid seed, but
 * we diverge in the CALL SEQUENCE:
 *
 *   - We construct TWO independent Hunspell instances from the identical
 *     aff/dic files.  Each one independently parses AF (alias) tables and
 *     independently builds and later destroys its own HashMgr.  This gives a
 *     second, differently-ordered route into ~HashMgr / HunspellImpl::~HunspellImpl.
 *
 *   - Before teardown we add consistency oracles that no sanitizer performs:
 *       [oracle:alias-determinism]  two instances built from identical input
 *                                   must agree on spell() for the same word.
 *       [oracle:spell-idempotent]   spell() called twice on the same live
 *                                   instance must return the same verdict
 *                                   (a corrupted/aliased flag table can make
 *                                   lookups non-deterministic).
 *       [oracle:suggest-stable]     suggest() on an unchanged instance must
 *                                   return an identical list on repeat call.
 *
 * A violation of any of these implies the alias/flag state parsed from the
 * same code region is corrupt even in a build where the destructor symptom is
 * suppressed, which is exactly what the double-free root cause would leave
 * behind.
 */

#include <hunspell/hunspell.hxx>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, static_cast<std::streamsize>(n));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_u);

    // Same carving as the reference harness: first byte is the word length.
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, static_cast<size_t>(wordlen));
    data += wordlen;
    size -= static_cast<size_t>(wordlen);

    // Split the remainder into aff and dic, same as the reference harness.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // --- Instance A: drive it like the reference harness does. ---
    bool spellA1 = false, spellA2 = false;
    std::vector<std::string> sugA1, sugA2;
    {
        Hunspell dictA("/tmp/test.aff", "/tmp/test.dic");

        spellA1 = dictA.spell(word);
        // Idempotence: a second identical query on the same live instance
        // must return the same verdict.  Aliased/overlapping flag buffers in
        // the HashMgr table can make repeated lookups disagree.
        spellA2 = dictA.spell(word);
        if (spellA1 != spellA2) {
            fprintf(stderr, "[oracle:spell-idempotent] spell() disagreed on "
                            "repeat call on the same instance\n");
            std::abort();
        }

        if (!spellA1) {
            sugA1 = dictA.suggest(word);
            sugA2 = dictA.suggest(word);
            if (sugA1 != sugA2) {
                fprintf(stderr, "[oracle:suggest-stable] suggest() returned a "
                                "different list on repeat call on the same "
                                "instance\n");
                std::abort();
            }
        }
        // dictA destroyed here -> HunspellImpl::~HunspellImpl -> ~HashMgr.
    }

    // --- Instance B: identical input, independent parse / build / teardown.
    // This is a second, differently-timed route into the same destructor
    // region, and lets us cross-check determinism of the alias table.
    {
        Hunspell dictB("/tmp/test.aff", "/tmp/test.dic");

        bool spellB = dictB.spell(word);

        // Two independent instances built from byte-identical aff/dic must
        // agree.  Disagreement means the alias/flag decoding produced
        // state-dependent garbage, i.e. the same corruption the double-free
        // stems from, surfacing as a wrong answer rather than a free.
        if (spellB != spellA1) {
            fprintf(stderr, "[oracle:alias-determinism] two Hunspell instances "
                            "built from identical aff/dic disagreed on spell()\n");
            std::abort();
        }

        if (!spellB) {
            std::vector<std::string> sugB = dictB.suggest(word);
            if (!spellA1 && sugB != sugA1) {
                fprintf(stderr, "[oracle:alias-determinism] two Hunspell "
                                "instances disagreed on suggest() output\n");
                std::abort();
            }
        }
        // dictB destroyed here -> second trip through ~HashMgr.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
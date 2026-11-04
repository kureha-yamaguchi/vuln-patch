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
 * Root cause: HashMgr::parse_aliasf() -> decode_flags() can push a partially
 * constructed / aliased flag array into aliasf (or leave the alias table in an
 * inconsistent state). When the HashMgr is destroyed, free_table() and the
 * aliasf cleanup loop walk that state and double-free. The crash site is the
 * destructor chain Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl ->
 * HashMgr::~HashMgr -> free_table().
 *
 * This harness keeps the reference harness's byte->file mapping (so the recorded
 * PoC stays a valid seed) but EXPLORES before anchoring:
 *   - it constructs TWO Hunspell objects over the same parsed aff/dic and drives
 *     alternate public entry points (add_dic, analyze, stem, suggest, morph,
 *     add/remove) on the first object so that the alias-table / hash-table state
 *     is exercised along call paths the generic harness never touches, BEFORE the
 *     objects are torn down (which is where the known double-free lives).
 *   - a metamorphic oracle checks determinism of spell() across two independently
 *     constructed dictionaries built from identical input; any correct
 *     implementation must agree. A mismatch fires a tagged oracle, catching a
 *     fix that merely suppressed the free-time symptom while leaving the parsed
 *     state corrupt.
 */

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size) {
    const char* data = reinterpret_cast<const char*>(data_in);

    if (size < 1)
        return 0;

    // --- same bytes-to-API mapping as the reference harness ---
    int wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // ---------------------------------------------------------------
    // EXPLORE BEFORE ANCHOR.
    // Build the first dictionary and drive many public entry points that
    // traverse the (possibly corrupt) alias / hash tables while the object is
    // still alive — different call paths into the touched region than the
    // generic spell()/suggest() the reference harness uses.
    // ---------------------------------------------------------------
    bool spell_a = false;
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Secondary dictionary load path -> another HashMgr pushed into
        // m_HMgrs, destroyed later in the same ~HunspellImpl loop.
        dict.add_dic("/tmp/test.dic");

        spell_a = dict.spell(word);

        // Morphological / analysis entry points: these consult aliasf/aliasm
        // tables filled by parse_aliasf/parse_aliasm.
        std::vector<std::string> res;
        res = dict.suggest(word);
        res = dict.analyze(word);
        res = dict.stem(word);
        res = dict.suffix_suggest(word);

        // Runtime mutation of the hash table (add/remove) — exercises
        // free_flag / table rehashing along a non-parse path.
        dict.add(word);
        dict.add_with_affix(word, word);
        dict.remove(word);

        // Query accessors that touch parsed state.
        (void)dict.get_dic_encoding();
        (void)dict.get_wordchars_utf16();

        // dict destroyed here -> ~Hunspell -> ~HunspellImpl -> ~HashMgr ->
        // free_table(): the anchored crash path for the recorded PoC, but
        // reached only after the exploration above has run.
    }

    // ---------------------------------------------------------------
    // Metamorphic oracle: a second, independently constructed dictionary over
    // the identical aff/dic files must give the same spell() verdict for the
    // same word. Any correct implementation is deterministic here.
    // ---------------------------------------------------------------
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        bool spell_b = dict2.spell(word);

        if (spell_a != spell_b) {
            fprintf(stderr,
                    "[oracle:spell-nondeterminism] identical dictionaries "
                    "disagree on spell() verdict: %d vs %d\n",
                    (int)spell_a, (int)spell_b);
            std::abort();
        }

        // Idempotence of spell(): repeated calls on the same live object must
        // agree with each other (state must not drift across queries).
        bool spell_b2 = dict2.spell(word);
        if (spell_b != spell_b2) {
            fprintf(stderr,
                    "[oracle:spell-instability] repeated spell() on same "
                    "object disagree: %d vs %d\n",
                    (int)spell_b, (int)spell_b2);
            std::abort();
        }
        // dict2 destroyed here -> same destructor chain again.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
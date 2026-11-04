/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the HashMgr::~HashMgr double-free.
 *
 * Root cause: parse_aliasf()/decode_flags() can populate aliasf[] (and the
 * related flag tables) with pointers that end up aliased or double-owned when
 * the .aff file supplies malformed AF alias definitions (bad counts, negative
 * numbers, embedded 0xff flag bytes, etc).  When the HashMgr is torn down,
 * free_table() and the aliasf[] delete[] loop in ~HashMgr() free memory that
 * was already freed, producing the double-free.
 *
 * The reference harness builds /tmp/test.aff and /tmp/test.dic from the fuzz
 * bytes and constructs a Hunspell object, whose destruction drives the crash
 * frames.  We keep that exact bytes-to-file mapping (so the recorded PoC stays
 * valid) but diverge by:
 *   - driving the parsed state through *several* query entry points (spell,
 *     suggest, analyze, stem, add/remove) before teardown, exercising more of
 *     the touched code,
 *   - constructing and destroying a SECOND Hunspell from the same files so the
 *     parse + destroy cycle runs twice (re-entrant use of the same malformed
 *     tables), which is a different call order into the destructor region.
 *
 * The destructor ordering of the two dicts also acts as an implicit oracle: a
 * correct implementation must tear down both independently without touching
 * freed memory.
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

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    const char* data = reinterpret_cast<const char*>(data_);

    if (size < 1)
        return 0;

    // --- SAME carving as the reference harness (keeps the PoC valid) ---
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

    // --- First dict: drive the parsed (possibly corrupt) state through many
    //     public query entry points, then let it be destroyed. ---
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        bool ok = dict.spell(word);
        if (!ok) {
            std::vector<std::string> sugg = dict.suggest(word);
            (void)sugg;
        }

        // Exercise additional morphological / lookup paths that walk the same
        // flag / alias tables built from the malformed AF lines.
        std::vector<std::string> a = dict.analyze(word);
        (void)a;
        std::vector<std::string> s = dict.stem(word);
        (void)s;
        std::vector<std::string> st = dict.stem(a);
        (void)st;

        // Add then remove: these mutate HashMgr tables at runtime, another way
        // to drive the alias/flag ownership logic before teardown.
        dict.add(word);
        dict.remove(word);

        // Destructor runs here -> HunspellImpl::~HunspellImpl ->
        // HashMgr::~HashMgr -> free_table()  (the crash region).
    }

    // --- Second, independent construction from the SAME malformed files.
    //     Re-parsing and re-destroying the same AF alias tables is a distinct
    //     call order into the destructor region; a correct implementation must
    //     handle it exactly as the first. ---
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        if (!dict2.spell(word))
            dict2.suggest(word);
        // second teardown of the same parsed shape
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
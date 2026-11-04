/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the HashMgr::~HashMgr() double-free.
 *
 * ROOT CAUSE (from the crash report): HashMgr::decode_flags() is called during
 * parse_aliasf(). When the alias-flag table (aliasf) parse encounters a
 * malformed/negative/oversized flag count or flag data, decode_flags walks off
 * the end or stores aliased/shared pointers into the flag structures. The
 * destructor chain Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl ->
 * HashMgr::~HashMgr -> free_table()/free_flag() then double-frees because two
 * table entries ended up owning the same buffer.
 *
 * The reference harness only ever constructs ONE Hunspell and never exercises
 * the destructor along a second, re-entrant path. To find SIBLINGS of the
 * reported double-free we:
 *   - keep the exact bytes->(aff,dic,word) mapping of the reference harness so
 *     the recorded PoC remains a valid seed and still drives decode_flags /
 *     parse_aliasf exactly as it did originally;
 *   - then diverge: we build and tear down the Hunspell object multiple times,
 *     and additionally exercise other public entry points (add/remove,
 *     analyze, stem, add_dic) that each cause further HashMgr construction /
 *     destruction cycles. Any one of those teardown paths hitting the same
 *     corrupted alias/flag table triggers the double-free along a path the fix
 *     may not have hardened.
 *
 * We intentionally do NOT hard-code the PoC bytes.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (len)
        f.write(buf, static_cast<std::streamsize>(len));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size) {
    const char* data = reinterpret_cast<const char*>(data_in);

    if (size < 1)
        return 0;

    // --- Same bytes->API mapping as the reference harness ---
    // first byte = word length
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split the remainder into aff + dic
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // --- Anchor: construct exactly like the reference harness does, so the
    //     recorded PoC drives parse_aliasf/decode_flags and then runs the
    //     HashMgr destructor chain on scope exit. ---
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // exercise the parsed state through several public entry points that
        // the reference harness does NOT call -- each one reads the (possibly
        // corrupt) alias/flag tables.
        if (!dict.spell(word)) {
            dict.suggest(word);
            dict.analyze(word);
            dict.stem(word);
        }

        // mutate the dictionary at runtime: add/remove re-touch HashMgr tables
        // and can create additional shared/aliased flag entries, stressing the
        // same ownership assumption that the destructor relies on.
        dict.add(word);
        dict.remove(word);
        if (!word.empty()) {
            dict.add_with_affix(word, word);
        }

        // destructor chain runs here -> HashMgr::~HashMgr -> free_table/free_flag
    }

    // --- Explore: a second, independent construct/destruct cycle over the
    //     same corrupt affix+alias data. A sibling double-free that only
    //     manifests when the table is re-parsed and re-destroyed will surface
    //     here along a path distinct from the single-object reference run. ---
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        // load the same aff/dic again as an extra dictionary -> extra HashMgr
        // pushed onto m_HMgrs, destroyed in the HunspellImpl destructor loop.
        dict2.add_dic("/tmp/test.dic");
        (void)dict2.spell(word);
        dict2.suggest(word);
        // teardown of both HashMgrs in m_HMgrs here.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
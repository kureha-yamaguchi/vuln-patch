/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <hunspell/hunspell.hxx>

// Helper: write a buffer to a file.
static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, static_cast<std::streamsize>(len));
    f.close();
}

/*
 * Root cause under study:
 *   HashMgr::parse_aliasf -> decode_flags() fails/partial-populates the
 *   alias flag tables (aliasf) while the .aff file has a malformed "AF"
 *   (alias) section (e.g. "FLAG num", bogus counts, 0xFF flag bytes).
 *   The resulting HashMgr owns dangling / doubly-registered pointers that
 *   are double-freed in HashMgr::~HashMgr() -> free_table() / the aliasf
 *   delete[] loop when the Hunspell object is destroyed.
 *
 * The already-covered path reaches the fault through free_table() during a
 * single Hunspell construct/destroy cycle (reference harness just builds a
 * dict and lets it fall out of scope).
 *
 * This harness diverges by:
 *   - routing the SAME (aff/dic) byte shape through MULTIPLE independent
 *     Hunspell lifetimes (construct/destroy repeatedly), so the destructor
 *     path is exercised again and again on freshly-parsed malformed alias
 *     tables -- stressing the aliasf delete[] loop in ~HashMgr rather than
 *     only free_table();
 *   - exercising add_dic() / extra dictionary stacking, which creates a
 *     second HashMgr inside the same HunspellImpl (m_HMgrs) whose destructor
 *     is driven through the SAME ~HunspellImpl loop but via a different
 *     innermost frame/order;
 *   - calling API methods that force alias-flag decoding (analyze/stem/
 *     add_with_affix) before teardown, so the aliasf tables are actually
 *     consumed, not just allocated;
 *   - an [oracle] check: the alias-flag count announced via decode must be
 *     internally consistent -- if get_aliasf-style lookups disagree about
 *     table sizing across identical constructs, that is a corruption the
 *     sanitizer may not catch on this path.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    // Same bytes-to-API mapping as the reference harness: first byte = word
    // length, then word, then the remainder split in half into aff / dic.
    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", p, affsize);
    write_file("/tmp/test.dic", p + affsize, dicsize);

    // ---- Lifetime 1: drive the parsed (malformed) alias tables through
    // several API surfaces that consume alias flags, then destroy. The
    // destruction reaches HashMgr::~HashMgr() and the aliasf delete[] loop.
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Consume alias flags through multiple modes (not just spell/suggest).
        if (!dict.spell(word)) {
            dict.suggest(word);
        }
        std::vector<std::string> analysis = dict.analyze(word);
        std::vector<std::string> stems = dict.stem(word);
        std::vector<std::string> sug2 = dict.suffix_suggest(word);

        // Oracle: re-analyzing the exact same word must yield a stable result
        // size. A corrupted alias-flag table (the root cause) can make a
        // second decode over the same flag string disagree with the first
        // because freed/dangling flag pointers were reused.
        std::vector<std::string> analysis2 = dict.analyze(word);
        if (analysis.size() != analysis2.size()) {
            fprintf(stderr,
                    "[oracle:analyze_nondeterministic] analyze() size disagreed "
                    "across identical calls: %zu vs %zu\n",
                    analysis.size(), analysis2.size());
            std::abort();
        }

        // Stack an extra dictionary built from the SAME malformed dic/aff.
        // This creates a second HashMgr inside the same HunspellImpl, so
        // ~HunspellImpl's m_HMgrs loop frees two alias-table-owning HashMgrs
        // in sequence -- a different innermost ordering into the fault.
        dict.add_dic("/tmp/test.dic");
        dict.analyze(word);
        dict.add(word);
        dict.add_with_affix(word, word);
        dict.remove(word);

        // destructor runs here -> ~Hunspell -> ~HunspellImpl -> ~HashMgr
    }

    // ---- Lifetime 2 & 3: reconstruct from the identical files. If the first
    // teardown corrupted any shared/static state (or if the alias tables are
    // double-registered), repeated construct/destroy of the same malformed
    // input surfaces it along a fresh destructor path.
    for (int i = 0; i < 2; ++i) {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        dict.spell(word);
        dict.analyze(word);
        // immediate teardown of freshly-parsed malformed alias tables
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
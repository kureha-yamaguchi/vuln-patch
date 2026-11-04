/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the HashMgr::~HashMgr double-free.
 *
 * Root cause: during .aff parsing (parse_aliasf -> decode_flags) an invalid
 * flag table can be assigned such that pointers are shared / aliased or a
 * table entry ends up pointing at memory also owned by another structure.
 * When the Hunspell object is destroyed, ~HashMgr -> free_table() frees those
 * entries, and the destructor then re-frees aliasf/aliasm (or free_utf_tbl
 * frees utf state), producing a double-free.
 *
 * The reference harness builds /tmp/test.aff + /tmp/test.dic from the input,
 * constructs a Hunspell, and does spell()/suggest(). The crash fires in the
 * destructor. To probe SIBLING paths into the *same* destructor chain we:
 *   - keep the exact bytes-to-file mapping of the reference harness so the
 *     recorded PoC remains a valid seed (anchor);
 *   - then EXPLORE: drive additional public API calls that force more of the
 *     alias/flag tables to be populated and walked (add_dic, analyze, stem,
 *     generate, suffix/affix enumeration) before the destructor runs, and
 *   - construct/destroy MULTIPLE Hunspell objects from the same parsed files
 *     (re-entrant use), so any shared-ownership corruption of the alias tables
 *     is exercised along a destruction order the original PoC did not use.
 *
 * We also install a lightweight oracle: the alias flag table decoded by the
 * .aff file must be self-consistent across two independent constructions of
 * the dictionary from identical files. A correct implementation is
 * deterministic; divergence in the stem/analyze results between two fresh
 * objects reading the same files signals corruption of the parsed state.
 */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, static_cast<std::streamsize>(n));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_u);

    // --- Same bytes-to-API mapping as the reference harness (ANCHOR) ---
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // --- Explore: first object drives many API paths that walk the
    //     alias/flag tables populated by parse_aliasf/decode_flags. ---
    std::vector<std::string> stems1;
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        if (!dict.spell(word))
            dict.suggest(word);

        // Force flag/alias table traversal via the morphological APIs.
        stems1 = dict.stem(word);
        (void)dict.analyze(word);
        (void)dict.suffix_suggest(word);

        // generate() cross-references flag tables between two words.
        if (!word.empty()) {
            std::vector<std::string> gen = dict.generate(word, word);
            (void)gen;
        }

        // Re-entrant use on the same live object: repeated queries can
        // re-touch cached alias pointers.
        (void)dict.spell(word);
        (void)dict.stem(word);

        // Add another dictionary built from the same files; this grows
        // m_HMgrs so the destructor walks (and frees) multiple HashMgr
        // instances that each parsed the same (possibly corrupt) alias
        // tables -- a different destruction fan-out than the PoC.
        dict.add_dic("/tmp/test.dic");
        (void)dict.spell(word);
        (void)dict.stem(word);

        // Destructor runs here -> ~HunspellImpl -> delete each HashMgr
        // -> ~HashMgr -> free_table()/free_utf_tbl. Sibling destruction path.
    }

    // --- Oracle: a correct, deterministic parser must yield identical
    //     stem results for two fresh objects reading identical files.
    //     If the alias tables were corrupted (shared/aliased pointers,
    //     stale entries) the second object may disagree even though no
    //     sanitizer necessarily fires. ---
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        std::vector<std::string> stems2 = dict2.stem(word);

        if (stems1.size() == stems2.size()) {
            for (size_t i = 0; i < stems1.size(); ++i) {
                if (stems1[i] != stems2[i]) {
                    fprintf(stderr,
                            "[oracle:determinism] stem() disagreed between "
                            "two identical dictionary constructions at index "
                            "%zu: '%s' vs '%s'\n",
                            i, stems1[i].c_str(), stems2[i].c_str());
                    std::abort();
                }
            }
        }
        // dict2 destructor exercises the destructor chain again.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
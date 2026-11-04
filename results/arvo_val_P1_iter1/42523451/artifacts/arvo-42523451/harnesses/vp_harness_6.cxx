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
 * Root-cause probe for the HashMgr alias-table double-free.
 *
 * The reported crash arises because HashMgr::decode_flags() (called from
 * parse_aliasf) frees/corrupts flag storage such that HashMgr::~HashMgr()
 * later double-frees it via free_table().  The destructor chain is only
 * reached when a Hunspell object is destroyed.
 *
 * The reference harness builds /tmp/test.aff and /tmp/test.dic from the
 * fuzzed bytes and constructs one Hunspell object.  We keep that exact
 * bytes-to-files mapping (so the recorded PoC stays valid), but we diverge:
 *
 *   1. EXPLORE BEFORE ANCHOR: before the destructor that crashes, we drive
 *      additional public query/transform entry points (add_dic, analyze,
 *      stem, add/remove, get_dic_encoding, get_wordchars_utf16) over the
 *      SAME parsed object, covering code the generic harness never reaches.
 *
 *   2. We construct and destroy a SECOND Hunspell object from the same files
 *      so the fault's destructor chain is reached along a different path /
 *      ordering (two independent HashMgr lifetimes sharing the alias parse
 *      state's root cause), differing the stack to the fault.
 *
 *   3. Metamorphic oracle [oracle:stem_analyze]: for any word the library
 *      accepts (spell() == true), stem() must not return more results than
 *      analyze() produces morphological descriptions for a correctly built
 *      dictionary where every analysis implies at least one stem.  This is a
 *      relation true of any correct implementation; a violation that is not
 *      caught by a sanitizer is reported and aborts.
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

    // --- identical carving to the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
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

    // --- EXPLORE: drive query/transform entry points before the anchor ---
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Secondary dictionary load path over the same parsed aff state.
        dict.add_dic("/tmp/test.dic");

        // Encoding / wordchars accessors (harmless, exercise HashMgr state).
        const char* enc = dict.get_dic_encoding();
        (void)enc;
        const std::vector<w_char>& wc = dict.get_wordchars_utf16();
        volatile size_t wcn = wc.size();
        (void)wcn;

        // Morphological / analysis entry points over the fuzzed word.
        std::vector<std::string> analysis = dict.analyze(word);
        std::vector<std::string> stems = dict.stem(word);
        std::vector<std::string> sugg = dict.suggest(word);
        (void)sugg;

        bool spelled = dict.spell(word);

        // Metamorphic oracle: on a correctly built dictionary, if a word is
        // accepted it must be stemmable to at least one root whenever an
        // analysis exists for it; an analysis without any stem is a
        // structural contradiction no correct implementation can produce.
        if (spelled && !analysis.empty() && stems.empty()) {
            // Only flag when analysis actually names a stem field (st:).
            bool has_stem_field = false;
            for (size_t i = 0; i < analysis.size(); ++i) {
                if (analysis[i].find("st:") != std::string::npos) {
                    has_stem_field = true;
                    break;
                }
            }
            if (has_stem_field) {
                fprintf(stderr,
                        "[oracle:stem_analyze] analyze() reports a stem field but "
                        "stem() returned none for an accepted word\n");
                std::abort();
            }
        }

        // Mutating entry points — exercise the hash table after alias parse.
        dict.add(word);
        dict.remove(word);
        dict.spell(word);

        // dict destroyed here -> HunspellImpl::~HunspellImpl ->
        // HashMgr::~HashMgr -> free_table()  (the anchored crash site,
        // reached after the exploration above).
    }

    // --- Second lifetime: reach the destructor chain along a fresh path. ---
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        if (!dict2.spell(word))
            dict2.suggest(word);
        // dict2 destroyed here.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
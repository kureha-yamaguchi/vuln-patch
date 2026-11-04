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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // Keep the reference harness's bytes->API mapping so the recorded PoC
    // stays a valid seed: first byte = word length, then word, then split
    // the remainder into aff / dic halves.
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    // Build the dictionary: this parses the .aff file, including any AF alias
    // table (parse_aliasf -> decode_flags), which is where the malformed
    // flag entries are created that the destructor later double-frees.
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: instead of (or in addition to) the generic spell/suggest
    // drive, exercise the morphological / affix entry points that pull the
    // alias tables (aliasf / aliasm) back out during lookup and that the
    // reference harness never calls. This touches the same parsed-but-
    // malformed alias state along different code paths before teardown,
    // while still guaranteeing we reach the ~HashMgr destructor region.

    // Encoding query first — cheap, forces the manager into a consistent
    // state and is a sibling public entry point.
    const std::string enc = dict.get_dic_encoding();

    // stem / analyze consume flag/alias data for the queried word.
    std::vector<std::string> stems = dict.stem(word);
    std::vector<std::string> analysis = dict.analyze(word);

    // generate with the morphological description we just extracted, if any:
    // this walks alias tables again through a distinct path.
    if (!analysis.empty()) {
        std::vector<std::string> gen = dict.generate(word, analysis[0]);
        (void)gen;
    }

    // add_with_affix injects a new dictionary entry that references the
    // (possibly malformed) alias-derived flags of an existing word — a
    // sibling route that re-enters the HashMgr flag machinery.
    if (!word.empty()) {
        dict.add_with_affix(word, word);
        dict.add(word);
    }

    // Also do the canonical spell/suggest so the PoC still exercises its
    // original path and mutations keep it meaningful.
    if (!dict.spell(word)) {
        std::vector<std::string> sugg = dict.suggest(word);
        (void)sugg;
    }

    // Metamorphic oracle: stem() must be stable across repeated calls on an
    // unchanged dictionary state read-only query. Any correct implementation
    // returns the same multiset of stems for the same input; a divergence
    // means internal alias/flag state was corrupted by the earlier calls
    // (the same class of bug as the double-free: shared mutable alias data).
    std::vector<std::string> stems2 = dict.stem(word);
    if (stems.size() == stems2.size()) {
        bool mismatch = false;
        for (size_t i = 0; i < stems.size(); ++i) {
            if (stems[i] != stems2[i]) { mismatch = true; break; }
        }
        if (mismatch) {
            fprintf(stderr,
                    "[oracle:stem-stability] repeated stem() disagreed on identical read-only query\n");
            std::abort();
        }
    }

    (void)enc;
    (void)stems;
    (void)analysis;

    // Returning destroys `dict`, running ~Hunspell -> ~HunspellImpl ->
    // ~HashMgr -> free_table over the malformed alias tables.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* libFuzzer harness probing HashMgr::~HashMgr double-free root cause
 * via corrupt AF alias-flag parsing in the .aff file. */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Keep the reference harness's bytes->API mapping so the recorded PoC
// remains a valid seed: first byte = word length, then word, then the
// remainder split in half into .aff / .dic.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char *p = reinterpret_cast<const char *>(data);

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

    const char *affdata = p;
    const char *dicdata = p + affsize;

    // Write aff file
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(affdata, affsize);
        aff.close();
    }
    // Write dic file
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(dicdata, dicsize);
        dic.close();
    }

    // Construct the dictionary: this parses the .aff (including AF alias
    // flag tables via HashMgr::parse_aliasf -> decode_flags), building the
    // HashMgr / aliasf state whose teardown is the crash site.
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Exercise additional public API paths to drive the parsed alias
        // state deeper before destruction, reaching code that references
        // the alias flag tables along more call paths than spell/suggest.
        if (!dict.spell(word)) {
            dict.suggest(word);
            dict.analyze(word);
            dict.stem(word);
            std::vector<std::string> morph = dict.analyze(word);
            dict.generate(word, word);
        } else {
            // Even for accepted words, poke morphology which touches aliasm.
            dict.analyze(word);
            dict.stem(word);
        }

        // Additional probes that may walk the hash tables / alias arrays.
        dict.add(word);
        dict.remove(word);
        (void)dict.get_dic_encoding();

        // dict goes out of scope here: Hunspell::~Hunspell ->
        // HunspellImpl::~HunspellImpl -> HashMgr::~HashMgr -> free_table().
        // The double-free sibling, if present, fires on this teardown.
    }

    // Re-construct and tear down again from the same parsed files: a
    // re-entrant path that stresses idempotency of alias-table setup/teardown.
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        if (!dict2.spell(word))
            dict2.suggest(word);
        // second destructor run
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
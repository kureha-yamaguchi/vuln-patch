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

/*
 * Root-cause probe for the double-free in HashMgr::~HashMgr().
 *
 * The crash arises because parse_aliasf() -> decode_flags() can push a
 * partially-built flag entry into the alias flag table (aliasf / flag array)
 * and then bail on a parse error, leaving the destructor to free the same
 * memory that free_table()/the aliasf cleanup already handled. The observed
 * PoC achieves this through a malformed "FLAG num" + "AF" alias section in
 * the .aff file (negative / out-of-range alias counts, high-byte flags, a
 * mismatched count line).
 *
 * The reference harness only ever constructs ONE Hunspell object and calls
 * spell()/suggest(). To reach the destructor along a path the fix may not
 * have hardened, we:
 *   - keep the reference bytes->files mapping identical (so the recorded PoC
 *     stays a valid seed for the .aff / .dic parse),
 *   - but exercise the parsed object in multiple ways and, crucially, build
 *     and tear down several Hunspell instances over the same files so the
 *     alias-table teardown path (HashMgr::~HashMgr) runs repeatedly and
 *     re-entrantly, which is where the double-free lives.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // Same carving as the reference harness: first byte is the word length.
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split the remainder into aff and dic, exactly like the reference target.
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    // First instance: construct, use, destruct. Construction runs the .aff
    // parser (parse_aliasf / decode_flags), which is where the corrupt
    // alias-flag table is built. Destruction runs HashMgr::~HashMgr().
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Drive additional parse-dependent code paths over the aliased flags,
        // so a corrupt alias table is touched by more than just the destructor.
        if (!dict.spell(word))
            dict.suggest(word);

        dict.analyze(word);
        dict.stem(word);
        dict.get_dic_encoding();

        std::vector<std::string> suffixes;
        dict.suffix_suggest(word);

        // Destructor fires here at end of scope -> HashMgr::~HashMgr().
    }

    // Second, independent instance over the SAME malformed files. Re-running
    // the full construct/parse/destruct cycle re-exercises the alias-table
    // teardown; if the alias table can be driven into a shared/double-owned
    // state, a second teardown is another way to surface it.
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        dict2.spell(word);
        dict2.suggest(word);
        // destructor at scope end
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
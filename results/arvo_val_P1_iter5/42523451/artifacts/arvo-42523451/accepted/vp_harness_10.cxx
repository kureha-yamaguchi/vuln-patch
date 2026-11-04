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

// H7: HunspellImpl::~HunspellImpl() — multiple dictionaries loaded via
// add_dic(), both reusing the same AF alias table/flags. The destructor's
// m_HMgrs loop deletes each HashMgr; if two managers share aliasf-derived
// pointers (borrowed vs owned ownership assumption at the container level),
// destroying the vector double-frees across managers.
//
// Route not taken by earlier harnesses: add_dic() for a SECOND dictionary
// that reuses the same AF alias indices as the primary, then let the
// Hunspell object's destruction run ~HunspellImpl's m_HMgrs loop.
//
// We also exercise add_dic() itself as the distinct public entry point and
// run spell() through BOTH managers before teardown.

// The primary .aff carries the AF alias table (the dialect the PoC lives in).
// We splice the fuzz bytes into the .aff body so the fuzzer drives the alias
// count/entry/flag-encoding fields (the controlling fields for this root
// cause) directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    // Carve: first byte = word length to probe, second byte = how much of the
    // payload goes to the second .dic (the rest becomes the primary .aff body).
    size_t wordlen = data[0];
    size_t dic2split = data[1];
    data += 2;
    size -= 2;

    if (wordlen > size)
        return 0;

    std::string word(reinterpret_cast<const char*>(data), wordlen);
    data += wordlen;
    size -= wordlen;

    // Remaining bytes become the primary .aff body verbatim — this is the
    // same bytes->API mapping the PoC was shaped for (AF table text goes into
    // the .aff). We do NOT re-encode; the fuzzer owns the alias indices.
    std::string affbody(reinterpret_cast<const char*>(data), size);

    // Carve how many bytes of the aff body ALSO get reused as the second
    // dictionary content, so the second manager references the same alias
    // table shape. Clamp split to available size only (not to "safe" values).
    if (dic2split > size)
        dic2split = size;
    std::string dic2body(reinterpret_cast<const char*>(data), dic2split);

    // The primary .dic: minimal, referencing alias index 1 so add_word stores
    // an aliasf[] pointer into the hash table (the borrowed-pointer sink).
    static const char kPrimaryDic[] =
        "2\n"
        "example/1\n"
        "sample/1\n";

    // Write files. The library owns the parsed state; we only own the files.
    {
        std::ofstream aff("/tmp/h7_test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(affbody.data(), affbody.size());
        aff.close();

        std::ofstream dic("/tmp/h7_test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(kPrimaryDic, sizeof(kPrimaryDic) - 1);
        dic.close();

        // Second dictionary: its body is carved from the SAME aff-derived
        // bytes so it references the same alias indices. This second dic gets
        // loaded via add_dic -> a new HashMgr in m_HMgrs reusing alias flags.
        std::ofstream dic2("/tmp/h7_test2.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        // Prefix a count line so parse is plausible, then splice fuzz bytes.
        dic2 << "2\nextra/1\nother/1\n";
        dic2.write(dic2body.data(), dic2body.size());
        dic2.close();
    }

    // Build the Hunspell object with the AF-carrying primary aff/dic.
    Hunspell dict("/tmp/h7_test.aff", "/tmp/h7_test.dic");

    // ROUTE: add a second dictionary. This is the public entry point not yet
    // exercised in combination with the alias-sharing teardown path — it
    // appends another HashMgr to m_HMgrs that reuses the same alias table
    // dialect/flags. Do the real work (lookups) through both managers before
    // the anchored teardown.
    dict.add_dic("/tmp/h7_test2.dic");

    // Drive the same input deeper: run queries so both HashMgrs' hash tables
    // are populated/consulted with alias-flagged entries before destruction.
    if (!dict.spell(word)) {
        dict.suggest(word);
    }
    dict.spell("example");
    dict.spell("extra");
    dict.suggest("exampel");

    // Falling off the end destroys `dict` -> Hunspell::~Hunspell ->
    // HunspellImpl::~HunspellImpl's m_HMgrs loop -> each HashMgr::~HashMgr ->
    // free_table. If the two managers share aliasf-derived pointers, the
    // container-level ownership assumption is violated here.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
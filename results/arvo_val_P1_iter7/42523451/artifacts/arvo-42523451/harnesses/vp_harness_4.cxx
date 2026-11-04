/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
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

/*
 * H4: HashMgr::free_table (alias-sharing condition).
 *
 * Root cause: free_table() deletes an entry's astr vector whenever
 * TESTAFF(astr, ONLYUPCASEFLAG) holds, assuming that proves private
 * ownership. With aliases (AF) in use, hentries can SHARE a pointer to
 * an aliasf[] vector that happens to contain the sentinel 65511, so
 * free_table() frees it and ~HashMgr() frees it again -> double free.
 *
 * Route (new vs. accepted set): after constructing from the fuzzed
 * aff/dic we drive runtime mutation APIs that create new hentries which
 * may share the same alias pointers before destroying the object:
 *   add_with_affix(word, example)  -- copies example's astr/alias
 *   add(word), remove(word)
 * This exercises the free_table ownership test along a runtime path the
 * parser-only harnesses do not take. We keep the reference harness
 * bytes->file mapping intact so the recorded PoC is a valid seed.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // first byte = length of the word (reference-harness mapping)
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split the rest into aff and dic (reference-harness mapping)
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

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Primary spell/suggest path (keeps the PoC meaningful as a seed).
    if (!dict.spell(word))
        dict.suggest(word);

    // --- NEW ROUTE: runtime mutation APIs that create hentries which may
    // share alias pointers from the parsed dictionary, driving the
    // free_table() ownership test through a path the parser-only
    // harnesses do not exercise.

    // Pick an example dic word to copy affixes from. The suggest/stem
    // calls below give us a real, dictionary-resident word to reference.
    std::string example;
    {
        std::vector<std::string> stems;
        dict.stem(stems, word);
        if (!stems.empty())
            example = stems[0];
    }
    if (example.empty())
        example = word;

    // add_with_affix copies the example entry's astr (possibly an alias
    // pointer bearing the sentinel) into the new hentry -> free_table may
    // double-free it on teardown.
    dict.add_with_affix(word, example);

    // Plain add() / remove() exercise the other ownership branches of
    // free_table / remove that depend on aliasf being empty.
    dict.add(example);
    dict.remove(word);
    dict.add_with_affix(example, word);

    // Re-check spell to touch the freshly mutated hashtable before dtor.
    dict.spell(word);
    dict.spell(example);

    // Hunspell goes out of scope here -> HunspellImpl::~HunspellImpl ->
    // HashMgr::~HashMgr -> free_table(): the anchored teardown route.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
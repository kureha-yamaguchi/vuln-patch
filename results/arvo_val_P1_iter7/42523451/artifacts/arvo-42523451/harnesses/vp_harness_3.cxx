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

// H4: HashMgr::free_table (alias-sharing condition).
//
// Root cause: free_table() deletes an hentry's astr whenever
// TESTAFF(astr, ONLYUPCASEFLAG) holds, even when aliasf is non-empty and the
// pointer is actually shared with an aliasf[] vector.  The parser is only one
// way to seat a sentinel-bearing shared alias pointer into a hentry; the
// runtime add_with_affix / add / remove / generate paths can create new
// hentries that reference the same aliased flag vectors.  If any such hentry
// shares a pointer whose vector contains 65511, the vector is freed by
// free_table() and then again by ~HashMgr over aliasf[], giving a double free.
//
// This harness anchors on the reference bytes->file mapping, builds a Hunspell
// over the fuzzed aff/dic, then drives the *runtime* mutation API (add_with_affix
// with a word modelled on an existing dic word, then generate/add/remove) BEFORE
// the object is destroyed.  generate() is not called by any accepted harness, so
// this opens a new route into the same ownership-test region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // ---- same bytes->API mapping as the reference harness ----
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

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE: exercise the runtime mutation API against the parsed
    //      alias state before teardown, so that on a fixed build the fuzzer
    //      continues to explore these paths. ----

    // Keep work bounded.
    if (word.size() > 256)
        word.resize(256);

    // add_with_affix: the example word is drawn from the fuzz-controlled word.
    // When the affix/dic defines AF aliases, the newly-created hentry can wind up
    // sharing an aliasf[] pointer (that is exactly the ownership assumption in
    // free_table we are probing).
    dict.add_with_affix(word, word);

    // add(): another path that inserts an hentry which can inherit a shared /
    // sentinel-bearing flag vector.
    dict.add(word);

    // generate(): not called by any accepted harness.  It walks hentries and
    // their flag vectors to synthesise morphological forms, driving the same
    // shared-alias structures through a distinct region entry point.
    {
        std::vector<std::string> forms;
        dict.generate(forms, word, word);
    }

    // remove(): on removal the astr vector is rebuilt/deleted only when aliasf is
    // empty; with aliases present the ownership bookkeeping between the old shared
    // pointer and free_table may diverge.
    dict.remove(word);

    // Trigger normal lookup too so the full entry graph is touched.
    if (!dict.spell(word))
        dict.suggest(word);

    // Hunspell destructor (Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl ->
    // HashMgr::~HashMgr -> free_table) runs here, at scope exit.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
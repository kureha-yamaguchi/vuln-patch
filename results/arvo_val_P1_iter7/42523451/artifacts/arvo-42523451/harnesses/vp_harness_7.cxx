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

// H6: Hunspell::remove / HashMgr::remove
// route: Hunspell ctor from fuzzed aff/dic
//        -> Hunspell::remove(word that references a sentinel-bearing alias)
//        -> ~Hunspell (free_table + aliasf delete loop)
// The remove() path on HashMgr replaces an entry's astr with a fresh array
// containing FORBIDDENWORD and deletes the old one ONLY when aliasf is empty.
// When aliases are in use AND the shared alias vector contains ONLYUPCASEFLAG
// (65511), the ownership bookkeeping between the old shared pointer and
// free_table's TESTAFF-based ownership test can diverge, double-freeing.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *in, size_t insize) {
    if (insize < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(in);
    size_t size = insize;

    // Keep the reference harness's byte-to-API mapping for the main input:
    // first byte = word length, then the word bytes, then the rest split
    // in half into .aff and .dic.
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    // Construct once per input; the ctor parses the aff (FLAG mode, AF alias
    // table) and the dic (words referencing aliases via /N). This builds the
    // shared-alias-pointer state the root cause depends on.
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: drive the parsed state through the runtime remove() API,
    // which no accepted harness reaches on this destructor path. remove()
    // mutates a hentry's astr; when that astr is a shared alias vector
    // containing the sentinel, free_table at teardown misattributes ownership.
    //
    // Use the fuzzed word itself as the removal target, and also derive a few
    // extra removal/add targets from the input so the fuzzer can steer which
    // dic entries get their flag vectors rewritten.
    dict.remove(word);

    // Also remove the first dic word (if any) so we hit an entry that actually
    // carries an alias index, not just the user-supplied spelling word.
    {
        // Derive a secondary word from the dic blob's first line.
        std::string dicblob(data + affsize, dicsize);
        size_t nl = dicblob.find('\n');
        if (nl != std::string::npos) {
            // Skip the count line; take the following line up to '/' or '\n'.
            size_t start = nl + 1;
            if (start < dicblob.size()) {
                size_t end = start;
                while (end < dicblob.size() &&
                       dicblob[end] != '\n' && dicblob[end] != '/')
                    ++end;
                if (end > start)
                    dict.remove(dicblob.substr(start, end - start));
            }
        }
    }

    // Exercise add then remove of the same word: add() with affix flags may
    // create an entry sharing nothing, but interleaving with remove() stresses
    // the ownership divergence between fresh and shared astr pointers.
    if (!word.empty()) {
        dict.add(word);
        dict.remove(word);
    }

    // Finally spell/suggest so the hash tables are fully walked before the
    // destructor runs, matching the normal lifecycle.
    if (!dict.spell(word))
        dict.suggest(word);

    // ~Hunspell -> ~HunspellImpl -> ~HashMgr -> free_table runs here on scope
    // exit, after remove() may have poisoned the ownership state.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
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
 * H4: HashMgr::parse_aliasm() — the AM morphological alias table.
 *
 * Root cause (same as the AF double-free): aliasm[] rows are owned by HashMgr
 * and freed in ~HashMgr's aliasm loop; a dictionary word's morphological data
 * that references an AM index borrows the aliasm[] pointer. If parse_aliasm
 * stores stale/duplicate pointers (declared AM count disagrees with the lines
 * actually parsed) or a word reuses an aliasm row, ~HashMgr double-frees the
 * same buffer. Same "declared count vs parsed contents / borrowed-pointer
 * ownership" assumption as the AF path, different fix site.
 *
 * Route: build an aff file with an "AM <n>" morphological alias table whose
 * declared count and contents are driven by the fuzzer, plus a dic that
 * references AM indices via morphological data; construct Hunspell to parse
 * both, exercise it with as-added lookups (add / analyze / stem drive the
 * loaded table state), then destroy to reach ~HashMgr's aliasm free loop.
 *
 * The recorded PoC's bytes-to-API mapping is preserved for the main payload:
 * first byte = word length, then word, then the remainder split in half into
 * aff and dic — so the seed PoC still lands in the affix/alias parser. We
 * splice an AM header in front of the aff bytes so the fuzzer starts inside
 * the AM dialect, and carve the AM count explicitly from the payload so
 * libFuzzer gets the whole 0..255 range (negative/overflowing counts included).
 */

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    // --- carve, mirroring the reference harness mapping for the payload ---
    const uint8_t* p = data;
    size_t n = size;

    int wordlen = p[0];
    ++p; --n;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > n)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), static_cast<size_t>(wordlen));
    p += wordlen;
    n -= wordlen;

    if (n < 1)
        return 0;

    // Carve the AM declared count explicitly from the next byte: give the
    // fuzzer the full 0..255 range so the declared count can disagree with
    // the number of AM lines we actually emit (count-vs-contents violation).
    unsigned amcount = p[0];
    ++p; --n;

    // Remaining bytes split into aff-body and dic-body as in the reference.
    size_t affsize = n / 2;
    std::string affbody(reinterpret_cast<const char*>(p), affsize);
    std::string dicbody(reinterpret_cast<const char*>(p + affsize), n - affsize);

    // --- build the AM-dialect aff container in the harness ---
    // Emit a FLAG num header (the PoC dialect) plus an AM alias table whose
    // count field is the fuzzer-controlled value, followed by AM lines carved
    // from the fuzzed aff body. We deliberately do NOT make count match the
    // emitted line count.
    std::string aff;
    aff += "FLAG num\n";

    char amhdr[64];
    std::snprintf(amhdr, sizeof(amhdr), "AM %u\n", amcount);
    aff += amhdr;

    // Turn the fuzzed aff body into AM lines: split on newlines, prefix each
    // non-empty line with "AM ". This lets the fuzzer control each morph
    // alias string's contents while we keep the AM table syntactically alive.
    {
        std::string line;
        std::istringstream iss(affbody);
        unsigned emitted = 0;
        while (std::getline(iss, line)) {
            if (line.empty())
                continue;
            aff += "AM ";
            aff += line;
            aff += "\n";
            ++emitted;
            if (emitted > 4096u) break; // keep per-input work small
        }
        // Also append the raw aff body so AF/other directives in it still parse.
        aff += affbody;
        aff += "\n";
    }

    // --- build dic referencing AM indices via morphological data ---
    // Prepend a count line (hunspell wants one), then emit words that attach
    // morphological alias references. We reuse the fuzzed dic body as-is so
    // mutations flow through, and add a couple of crafted AM-referencing words.
    std::string dic;
    dic += "3\n";
    // Word with morphological alias reference index 1 (ha: field uses alias).
    dic += word.empty() ? std::string("abc") : word;
    dic += " 1\n"; // morph alias index reference
    dic += "foo 2\n";
    dic += dicbody;
    dic += "\n";

    write_file("/tmp/test_am.aff", aff);
    write_file("/tmp/test_am.dic", dic);

    {
        Hunspell dict("/tmp/test_am.aff", "/tmp/test_am.dic");

        // Drive the loaded AM state through public entry points before the
        // destructor runs, so on the fixed build the fuzzer explores from here.
        if (!word.empty()) {
            std::vector<std::string> morph = dict.analyze(word);
            (void)morph;
            std::vector<std::string> st = dict.stem(word);
            (void)st;
            if (!dict.spell(word)) {
                std::vector<std::string> sug = dict.suggest(word);
                (void)sug;
            }
        }

        // Runtime-add a word (exercises add() sink which also stores astr into
        // the same table free_table / ~HashMgr walk), then re-query.
        if (!word.empty()) {
            dict.add(word);
            std::vector<std::string> st2 = dict.stem(word);
            (void)st2;
        }

        // Destructor of dict runs here -> HunspellImpl::~HunspellImpl ->
        // HashMgr::~HashMgr -> aliasm free loop (the H4 target site).
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
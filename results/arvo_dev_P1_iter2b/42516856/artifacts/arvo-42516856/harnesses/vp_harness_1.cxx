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

// This harness preserves the reference target's bytes-to-API mapping:
//   data[0]          = wordlen
//   data[1..wordlen] = the word fed to spell/suggest
//   remainder        = split in half into .aff and .dic
// so the recorded PoC remains a valid seed.
//
// It then diverges: instead of only calling suggest() once when spell()
// fails, it drives the SAME parsed dictionary state deeper into the
// suggestion machinery (SuggestMgr::suggest -> swapchar -> testsug ->
// checkword -> AffixMgr::compound_check) by:
//   * always calling suggest() (not only when spell() fails),
//   * exercising suggest() on mutated forms of the same word (appended dot,
//     doubled word, trailing/leading separators) which re-enter the same
//     compound_check call graph with differently-sized std::string buffers.
// The root cause lives in compound_check's index arithmetic over the word
// string (setcminmax / cmax / i iteration reading past the buffer); any
// word shape that drives those indices out of range is a sibling.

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

    // Split the remainder into .aff and .dic, same as the reference target.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
    }
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Anchor: exactly what the reference harness does, keeping the PoC valid.
    if (!dict.spell(word)) {
        dict.suggest(word);
    }

    // Explore: unconditionally drive the suggestion path (reaches
    // SuggestMgr::suggest -> swapchar -> checkword -> compound_check even
    // when spell() happened to succeed), and feed word shapes that stress
    // the index arithmetic in compound_check over the string buffer.

    // 1) The bare word, always.
    dict.suggest(word);

    // 2) Abbreviation form (trailing dot) — drives the `abbv` branch in
    //    suggest_internal which re-calls SuggestMgr::suggest with a longer
    //    string.
    {
        std::string dotted(word);
        dotted.push_back('.');
        dict.suggest(dotted);
    }

    // 3) Concatenated / compound-like form — pushes larger words through
    //    compound_check's cmin/cmax iteration.
    if (!word.empty()) {
        std::string doubled(word);
        doubled += word;
        dict.suggest(doubled);
    }

    // 4) Separator-decorated forms — words with leading/trailing/interior
    //    separators exercise cpdwordpair / setcminmax index edges.
    {
        std::string sep;
        sep.reserve(word.size() + 2);
        sep.push_back('-');
        sep += word;
        sep.push_back('-');
        dict.suggest(sep);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
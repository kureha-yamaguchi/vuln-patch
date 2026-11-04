/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the hunspell suggest()/compound_check() read-overflow.
 *
 * Root cause (from the crash report): compound_check() derives loop bounds via
 * setcminmax() from the ORIGINAL `word`/len, then indexes into a working buffer
 * `st` (a copy of the word that may be mutated by checkcpdtable rewriting) and
 * into `word` itself at offsets `i`/`scpd`. When the mutation candidate built by
 * the suggestion machinery (swapchar/replchars/forgotchar/.../capchars) produces
 * a byte string whose length / UTF-8 structure violates those index assumptions,
 * compound_check reads past the end of the heap-allocated string copy created in
 * SuggestMgr::suggest (frame #1 of the allocation stack).
 *
 * The existing fuzz target only reaches this through a single spell()+suggest()
 * pair. To probe siblings we keep the SAME bytes->API mapping (first byte = word
 * length, remainder split into .aff/.dic), anchoring the recorded PoC, and then
 * EXPLORE: we drive the same parsed dictionary state through suggest() with
 * several derived variants of the word (suffixed with '.', re-suggested on the
 * returned candidates, re-entrant use). Every variant walks the same
 * suggest_internal -> SuggestMgr::suggest -> swapchar/testsug/checkword ->
 * compound_check call graph, exercising additional ways to hit the same
 * out-of-bounds index logic.
 */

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

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_u);

    /* Keep the reference harness's bytes->API mapping verbatim so the recorded
     * PoC remains a valid seed: first byte = length of the word, as a signed
     * char compared against the remaining size. */
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    /* Split the remainder into .aff and .dic exactly as the reference does. */
    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    /* ---- ANCHOR: the original path ---- */
    if (!dict.spell(word)) {
        std::vector<std::string> sugs = dict.suggest(word);

        /* ---- EXPLORE 1: re-feed returned candidates back through suggest().
         * Each candidate is a differently-shaped byte string that still flows
         * into SuggestMgr::suggest -> swapchar/testsug/checkword ->
         * compound_check, exercising the same index logic with new lengths. */
        size_t limit = sugs.size() < 8 ? sugs.size() : 8;
        for (size_t i = 0; i < limit; ++i) {
            const std::string& cand = sugs[i];
            if (cand.empty())
                continue;
            if (!dict.spell(cand))
                dict.suggest(cand);
        }
    }

    /* ---- EXPLORE 2: abbreviation form. A trailing '.' pushes the suggest
     * machinery down the `abbv` branch (suggest_internal re-calls
     * pSMgr->suggest with an extra '.' appended), another distinct length into
     * the same compound_check index arithmetic. */
    {
        std::string wdot = word;
        wdot.push_back('.');
        if (!dict.spell(wdot))
            dict.suggest(wdot);
    }

    /* ---- EXPLORE 3: a padded / longer word. Growing the word changes cmin/cmax
     * and the UTF-8 character-boundary scanning inside compound_check, another
     * sibling way to violate the loop-bound assumptions. */
    if (!word.empty() && word.size() < 64) {
        std::string wpad = word + word;
        if (!dict.spell(wpad))
            dict.suggest(wpad);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
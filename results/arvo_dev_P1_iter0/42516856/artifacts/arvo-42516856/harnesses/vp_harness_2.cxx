/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the Hunspell suggest()/compound_check heap-buffer-overflow.
 *
 * Root cause: compound_check() (and the suggest* machinery that feeds it)
 * indexes into a std::string candidate whose byte layout the suggestion
 * generators (swapchar, replchars, extrachar, etc.) have mutated, while the
 * UTF-8 skip loops and setcminmax()-derived cmin/cmax bounds assume the
 * candidate still satisfies the invariants of a cleaned word.  A candidate
 * that is shorter/longer than cmax expects, or whose trailing bytes form an
 * incomplete UTF-8 sequence, walks the index past the end of the buffer and
 * produces an out-of-bounds READ.
 *
 * The reference harness carves [wordlen][word][aff][dic] and calls
 * spell()/suggest().  We keep that exact bytes-to-API mapping (so the recorded
 * PoC remains a valid seed) but EXPLORE: we drive the same parsed dictionary
 * through several sibling entry paths and suggestion call orders, and add a
 * metamorphic oracle on suggest() (idempotence / self-consistency) that no
 * sanitizer checks.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <algorithm>

#include <hunspell/hunspell.hxx>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // ---- carve inputs: SAME layout as the reference harness ----
    int wordlen = static_cast<unsigned char>(data[0]); // reference uses data[0] as length
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split remainder into aff + dic
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- ANCHOR: the original crashing path ----
    bool ok = dict.spell(word);
    if (!ok) {
        std::vector<std::string> sug1 = dict.suggest(word);

        // ---- METAMORPHIC ORACLE: idempotence / self-consistency of suggest() ----
        // Running suggest() twice on the same word (same dictionary state) must
        // yield an identical suggestion list.  A fix that only papers over the
        // overflow by leaving the candidate in an inconsistent state, or that
        // mutates shared AffixMgr/SuggestMgr buffers, would diverge here even
        // without a sanitizer trip.
        std::vector<std::string> sug2 = dict.suggest(word);
        if (sug1 != sug2) {
            fprintf(stderr,
                    "[oracle:suggest-nondeterministic] suggest(word) differs between "
                    "identical consecutive calls (%zu vs %zu entries)\n",
                    sug1.size(), sug2.size());
            std::abort();
        }

        // Each suggestion must itself be spellable by the same dictionary:
        // suggest() is supposed to only emit words it believes are valid.
        // A sibling bug in the compound/affix machinery can emit garbage that
        // fails its own spell() round-trip.  Guard against library-rejected
        // empties so we don't raise false positives.
        for (size_t i = 0; i < sug1.size(); ++i) {
            const std::string& s = sug1[i];
            if (s.empty())
                continue;
            // suggestions that contain a space are two-word compounds;
            // spell() won't accept them as a single token, so skip those.
            if (s.find(' ') != std::string::npos)
                continue;
            // Feeding each suggestion back into spell()/suggest() exercises the
            // same compound_check / checkword region with candidate strings the
            // generators produced, which is exactly where the overflow lives.
            bool sp = dict.spell(s);
            if (!sp) {
                // Re-suggest on the rejected suggestion to re-enter the
                // vulnerable path along a different candidate shape.
                std::vector<std::string> inner = dict.suggest(s);
                (void)inner;
            }
        }
    }

    // ---- EXPLORE: sibling entry paths into the same region ----
    // analyze() and stem() also walk the affix/compound machinery with the
    // same assumptions about word layout; drive them too so mutations of the
    // PoC reach compound_check via alternate call orders.
    {
        std::vector<std::string> an = dict.analyze(word);
        (void)an;
        std::vector<std::string> st = dict.stem(word);
        (void)st;
    }

    // Variant candidate shapes that stress the UTF-8 skip / cmin-cmax bounds:
    // trailing truncated byte, duplicated word (compound trigger), appended dot
    // (abbrev path in suggest_internal).
    if (!word.empty()) {
        std::string trimmed = word.substr(0, word.size() - 1);
        if (!dict.spell(trimmed)) {
            std::vector<std::string> s = dict.suggest(trimmed);
            (void)s;
        }

        std::string doubled = word + word;
        if (doubled.size() < 60000) {
            if (!dict.spell(doubled)) {
                std::vector<std::string> s = dict.suggest(doubled);
                (void)s;
            }
        }

        std::string dotted = word;
        dotted.push_back('.');
        if (!dict.spell(dotted)) {
            std::vector<std::string> s = dict.suggest(dotted);
            (void)s;
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
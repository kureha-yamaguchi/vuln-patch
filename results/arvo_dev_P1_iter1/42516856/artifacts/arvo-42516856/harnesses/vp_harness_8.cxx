/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the compound_check heap-buffer-overflow.
 *
 * Root cause (as named by the crash report): compound_check()/checkword()
 * index into `word` / `st` using offsets (i, cmin..cmax, scpd substring
 * compares, st.replace with word.substr(...)) that are derived from the
 * ORIGINAL word length, while the suggestion machinery hands it candidate
 * strings that have been mutated (swapchar swaps bytes, forgotchar inserts,
 * extrachar deletes, replchars substitutes multi-byte sequences, etc.).
 * When a candidate is a split/truncated/extended multibyte string the
 * UTF-8 "skip to end of character" loop in compound_check walks past the
 * buffer end -> OOB READ of size 1.
 *
 * The already-walked path is: spell() fails -> suggest() -> swapchar ->
 * checkword(cpdsuggest=1) -> compound_check. To add evidence we drive the
 * SAME parsed dictionary/aff state through DIFFERENT entry points and modes
 * of the public API BEFORE anchoring on suggest():
 *   - suggest() on several *derived* word shapes (longer, with trailing dot
 *     to reach the `abbv` branch, case-mutated to reach INITCAP/HUHCAP
 *     capchars/mkinitcap paths, and spellml XML path);
 *   - repeated/re-entrant use of the same object;
 *   - an oracle: suggest() must be idempotent on the set of returned
 *     strings in the sense that every suggestion, re-fed to suggest(), must
 *     not itself crash and the library must treat a suggested word
 *     consistently (spell(suggestion) answered twice must agree). A
 *     disagreement is reported with a tagged oracle.
 *
 * This reaches capchars/replchars/doubletwochars/badcharkey/spellml and the
 * INITCAP/HUHCAP cleanword routes that the plain harness never exercises,
 * and the final suggest() still reproduces the anchored path for the seed.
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
    if (n)
        f.write(buf, n);
    f.close();
}

// Return true if spell() agrees with itself across two calls (consistency oracle).
static bool spell_consistent(Hunspell& dict, const std::string& w) {
    bool a = dict.spell(w);
    bool b = dict.spell(w);
    return a == b;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's byte->API mapping so the recorded PoC
    // stays a valid seed: first byte is the word length, then the word,
    // then the remainder split in half into .aff and .dic.
    int wordlen = static_cast<signed char>(data[0]);
    const char* p = reinterpret_cast<const char*>(data) + 1;
    size_t rem = size - 1;

    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(p, static_cast<size_t>(wordlen));
    p += wordlen;
    rem -= wordlen;

    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;

    write_file("/tmp/test.aff", p, affsize);
    write_file("/tmp/test.dic", p + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- EXPLORE BEFORE ANCHOR ----------------------------------------
    // Drive the same parsed state through under-fuzzed entry paths first.
    // Each of these can reach capchars/replchars/doubletwochars/badcharkey,
    // the INITCAP/HUHCAP cleanword2/mkinitcap routes, and spellml, without
    // necessarily going through the already-walked swapchar->compound_check
    // path for the original PoC bytes.

    // 1) A trailing-dot variant -> exercises the `abbv` branch in
    //    suggest_internal (a second pSMgr->suggest on word + ".").
    {
        std::string w = word;
        w.push_back('.');
        if (!dict.spell(w)) {
            std::vector<std::string> s = dict.suggest(w);
            (void)s;
        }
    }

    // 2) A capitalized variant -> steers captype into INITCAP/HUHCAP,
    //    reaching capchars/mkinitcap/mkallsmall2 paths.
    if (!word.empty()) {
        std::string w = word;
        if (w[0] >= 'a' && w[0] <= 'z')
            w[0] = static_cast<char>(w[0] - ('a' - 'A'));
        else
            w[0] = 'A';
        if (!dict.spell(w)) {
            std::vector<std::string> s = dict.suggest(w);
            (void)s;
        }
    }

    // 3) An XML / spellml probe -> only path into HunspellImpl::spellml.
    //    Prefix the word with the simplified-API XML marker so the
    //    word.compare(..., SPELL_XML, ...) branch is taken.
    {
        std::string xml = "<?xml?><query type=\"analyze\"><word>";
        xml += word;
        xml += "</word></query>";
        std::vector<std::string> s = dict.suggest(xml);
        (void)s;
    }

    // 4) A doubled word -> longer candidates feed doubletwochars and the
    //    compound split logic with different offsets than the seed.
    {
        std::string w = word + word;
        if (!dict.spell(w)) {
            std::vector<std::string> s = dict.suggest(w);
            (void)s;
        }
    }

    // ---- ANCHOR: original path for the recorded PoC -------------------
    // This is the call that reproduces the known compound_check path for
    // the seed; on a fixed build it runs to completion and the oracle below
    // gets a chance to fire.
    std::vector<std::string> suggestions;
    bool ok = dict.spell(word);
    if (!ok)
        suggestions = dict.suggest(word);

    // ---- ORACLE: self-consistency of spell() over returned words -----
    // A correct spell checker must answer spell() deterministically for the
    // same input given unchanged state. Any suggestion it produced is also a
    // valid word string; re-querying it twice must agree. A disagreement
    // indicates state corruption inside the suggestion/compound machinery
    // (e.g. an out-of-bounds read that happened not to be caught, or a
    // stale cached length) that no sanitizer would flag on a non-crashing
    // run. Guard against enormous lists to stay within time limits.
    size_t limit = suggestions.size();
    if (limit > 32)
        limit = 32;
    for (size_t i = 0; i < limit; ++i) {
        const std::string& sg = suggestions[i];
        if (sg.empty())
            continue;
        if (!spell_consistent(dict, sg)) {
            fprintf(stderr,
                    "[oracle:spell-nondeterministic] spell() disagreed with "
                    "itself for a suggested word (len=%zu)\n",
                    sg.size());
            std::abort();
        }
    }

    // Also assert spell() on the original word is self-consistent.
    if (!spell_consistent(dict, word)) {
        fprintf(stderr,
                "[oracle:spell-nondeterministic] spell() disagreed with "
                "itself for the input word (len=%zu)\n",
                word.size());
        std::abort();
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
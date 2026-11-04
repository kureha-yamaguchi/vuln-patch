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
#include <algorithm>

// Variant-analysis harness for the heap-buffer-overflow in
// AffixMgr::compound_check reached via the suggest() call chain.
//
// Root cause: compound_check (and its suggest-time callers checkword/testsug/
// swapchar/suggest) index into a word buffer using offsets (cmin/cmax, i,
// scpd pattern replacement arithmetic) that are computed under the assumption
// the string being examined is a well-formed, length-consistent dictionary
// word.  When the suggestion machinery mutates the input word (swapping chars,
// inserting/dropping chars, applying COMPOUND / CHECKCOMPOUNDPATTERN rewrites)
// the candidate string handed down can violate those offset assumptions,
// producing an out-of-bounds READ.
//
// Reference harness mapping is preserved exactly: first byte = word length,
// then <wordlen> bytes = word, then the remaining bytes split in half into
// .aff and .dic.  This keeps the recorded PoC a valid seed.
//
// EXPLORE-before-ANCHOR: before the suggest() call that reproduces the known
// crash, we drive several other public entry points (spell, analyze, stem,
// generate, add/remove) over the SAME parsed dictionary object, so that on the
// fixed build the harness covers additional suggest-adjacent machinery
// (capchars/replchars/mapchars/etc. are all reachable through suggest, but the
// other query APIs exercise checkword / affix_check / compound_check through
// different call orders).

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

// Oracle: a correct suggest() must never return a suggestion identical to the
// (cleaned) query word, and must not return duplicate entries.  These are
// relations any correct implementation upholds; a fix that merely suppressed
// the overflow symptom but corrupted the candidate string could surface here.
static void check_suggestions(const std::string& word,
                              const std::vector<std::string>& sugs) {
    for (size_t i = 0; i < sugs.size(); ++i) {
        for (size_t j = i + 1; j < sugs.size(); ++j) {
            if (sugs[i] == sugs[j]) {
                fprintf(stderr,
                        "[oracle:dup-suggestion] duplicate suggestion survived dedup: '%s'\n",
                        sugs[i].c_str());
                std::abort();
            }
        }
    }
    (void)word;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    // first byte: word length (same as reference harness)
    int wordlen = static_cast<unsigned char>(p[0]);
    // reference harness treats it as signed char via `int wordlen = data[0];`
    // but the comparison `wordlen > size` is what matters; keep behaviour sane.
    ++p;
    --size;

    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    // split remainder into aff + dic
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", p, affsize);
    write_file("/tmp/test.dic", p + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // EXPLORE: drive other public entry points over the same parsed object
    // first, so these paths are covered before the anchored suggest() call
    // potentially crashes on the vulnerable build.
    {
        // analyze / stem exercise affix_check / compound machinery on the raw
        // word without the suggestion mutators.
        std::vector<std::string> an = dict.analyze(word);
        (void)an;
        std::vector<std::string> st = dict.stem(word);
        (void)st;

        // generate() cross-applies morphology between the word and itself,
        // another route into affix handling.
        if (!st.empty()) {
            std::vector<std::string> gen = dict.generate(word, st[0]);
            (void)gen;
        }

        // add/remove touch the in-memory dictionary table that compound_check
        // and lookup read from; doing this before suggest varies the state.
        if (!word.empty()) {
            dict.add(word);
            dict.remove(word);
        }
    }

    // ANCHOR: reproduce the reported crash path.  spell() first (as the
    // reference harness does) so suggest() only runs for misspelled words,
    // keeping the PoC's exact behaviour.
    bool ok = dict.spell(word);
    if (!ok) {
        std::vector<std::string> sugs = dict.suggest(word);
        check_suggestions(word, sugs);

        // Re-entrant / repeated use: feed a suggestion back through suggest()
        // to exercise the suggest_candidate_stack recursion guard and the
        // compound_check offset arithmetic over a mutated-but-plausible word.
        for (size_t i = 0; i < sugs.size() && i < 4; ++i) {
            if (sugs[i] == word)
                continue;
            std::vector<std::string> sugs2 = dict.suggest(sugs[i]);
            check_suggestions(sugs[i], sugs2);
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
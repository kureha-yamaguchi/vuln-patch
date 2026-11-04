/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Variant-analysis harness for the hunspell compound_check heap-buffer-overflow.
 *
 * Root cause (from the crash report): compound_check walks the word via
 * indices [cmin,cmax) computed by setcminmax over a *modified* buffer `st`
 * (patched with checkcpdtable patterns), but then reads from the original
 * `word` and from `st[i]` with indices sized against a length that no longer
 * matches the buffer that was actually indexed.  The fault is a 1-byte READ
 * past a std::string allocated as a copy of the candidate word while the
 * suggestion machinery mutates and re-measures candidate strings.
 *
 * Sibling-bug strategy:
 *   - Keep the reference harness's byte->API mapping EXACTLY so the recorded
 *     PoC remains a valid seed (first byte = word length, rest split into
 *     aff/dic).
 *   - EXPLORE BEFORE ANCHOR: drive the SAME parsed Hunspell object through
 *     additional public entry points (spell, analyze, stem, add/remove,
 *     a second suggest with a mutated word, suggest after dictionary edit)
 *     so that the candidate-generation region is exercised along stacks the
 *     original walk never took.
 *   - Add a metamorphic oracle around suggest(): a correct implementation
 *     must never return a suggestion byte-identical to the misspelled input
 *     it was asked to correct, and must never return duplicate suggestions.
 *     Those relations hold for ANY correct implementation and fire where no
 *     sanitizer does, catching a fix that merely suppresses the OOB symptom
 *     while leaving the index bookkeeping wrong.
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

// Oracle: suggestions must be internally distinct and must not echo the input.
static void check_suggestions(const std::string& word,
                              const std::vector<std::string>& sugg) {
    for (size_t i = 0; i < sugg.size(); ++i) {
        // A suggestion identical to the (presumed-misspelled) query word is a
        // logic error for any correct suggester: it "corrects" to itself.
        if (sugg[i] == word) {
            fprintf(stderr,
                    "[oracle:suggest-echoes-input] suggestion[%zu] equals query word\n",
                    i);
            std::abort();
        }
        for (size_t j = i + 1; j < sugg.size(); ++j) {
            if (sugg[i] == sugg[j]) {
                fprintf(stderr,
                        "[oracle:suggest-duplicate] duplicate suggestions at %zu and %zu\n",
                        i, j);
                std::abort();
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // --- same bytes->API mapping as the reference harness ---
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---------------------------------------------------------------
    // EXPLORE BEFORE ANCHOR.
    // Exercise other public entry points on the SAME parsed object first,
    // so coverage of the candidate-generation region accrues along stacks
    // distinct from the original suggest() crash path before we (possibly)
    // re-enter that path.
    // ---------------------------------------------------------------

    // 1) analyze / stem drive affix_check / compound machinery directly.
    {
        std::vector<std::string> a = dict.analyze(word);
        std::vector<std::string> s = dict.stem(word);
        (void)a;
        (void)s;
        if (!a.empty()) {
            // stem(analysis-vector) is another path into the morphological code
            std::vector<std::string> s2 = dict.stem(a);
            (void)s2;
        }
    }

    // 2) spell on a derived word (append a dot) — a *different* cleanword2 /
    //    captype route than the raw word, feeding compound_check with an
    //    abbreviation-shaped candidate.
    {
        std::string dotted = word;
        dotted.push_back('.');
        bool ok = dict.spell(dotted);
        if (!ok) {
            std::vector<std::string> sd = dict.suggest(dotted);
            check_suggestions(dotted, sd);
        }
    }

    // 3) Mutate the dictionary at runtime (add then suggest): changes the
    //    hentry table that compound_check / lookup walk over, exercising the
    //    same indexing logic against a freshly-grown table — a sibling state
    //    the recorded PoC never reaches.
    if (!word.empty()) {
        dict.add(word);
        std::string q = word;
        // ask to suggest on a 1-char-swapped variant so swapchar/testsug run
        if (q.size() >= 2)
            std::swap(q[0], q[1]);
        std::vector<std::string> sm = dict.suggest(q);
        check_suggestions(q, sm);
        dict.remove(word);
    }

    // ---------------------------------------------------------------
    // ANCHOR: the original crash path, now guarded by the metamorphic oracle.
    // On the vulnerable build the PoC still faults here; on a fixed build the
    // oracle has a chance to catch residual index bookkeeping errors.
    // ---------------------------------------------------------------
    if (!dict.spell(word)) {
        std::vector<std::string> sugg = dict.suggest(word);
        check_suggestions(word, sugg);

        // Idempotence-ish relation: re-suggesting on the same word must be
        // deterministic in count for a stateless query.
        std::vector<std::string> sugg2 = dict.suggest(word);
        if (sugg.size() != sugg2.size()) {
            fprintf(stderr,
                    "[oracle:suggest-nondeterministic] suggestion count changed "
                    "%zu -> %zu for identical query\n",
                    sugg.size(), sugg2.size());
            std::abort();
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
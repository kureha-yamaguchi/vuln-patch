/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Defensive variant-analysis harness for the hunspell suggest/compound_check
 * heap-buffer-overflow. This variant does NOT drive the input straight into the
 * original crash path. Instead it exercises the SIBLING public entry points of
 * the same region (spell / analyze / stem / add / remove) with the SAME parsed
 * dictionary state, and then installs metamorphic oracles that no sanitizer
 * performs. The oracles catch a fix that merely suppressed the overflow symptom
 * while leaving the underlying index/length invariants violated.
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
#include <algorithm>

// Keep the reference harness byte mapping so the recorded PoC stays a valid
// seed: [0] = wordlen, [1..wordlen] = word, remainder split in half -> aff/dic.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *raw, size_t rawsize) {
    const char *data = reinterpret_cast<const char *>(raw);
    size_t size = rawsize;

    if (size < 1)
        return 0;

    int wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ----------------------------------------------------------------------
    // EXPLORE BEFORE ANCHOR.
    // Drive the SAME parsed dictionary through sibling public entry points of
    // the touched region first. These use the same affix/compound tables that
    // compound_check indexes with the fragile cmin/cmax window, but reach them
    // via different call stacks (spell -> checkword -> compound_check, analyze
    // / stem -> morphgen paths). A fault that surfaces here is a sibling.
    // ----------------------------------------------------------------------

    // 1) spell(): routes word through HunspellImpl::checkword -> compound_check
    //    with a DIFFERENT (non-suggest) call chain and cpdsuggest state.
    bool spell_ok = dict.spell(word);

    // 2) analyze(): morphological analysis, exercises affix/compound tables.
    std::vector<std::string> analysis = dict.analyze(word);

    // 3) stem() on the word and on its analyses.
    std::vector<std::string> stems = dict.stem(word);
    if (!analysis.empty()) {
        std::vector<std::string> stems2 = dict.stem(analysis);
        (void)stems2;
    }

    // 4) Dynamic dictionary mutation then re-query: add/remove reshuffle the
    //    hash table that lookup()/compound_check read, a different way to
    //    violate the same length/index assumptions.
    if (!word.empty()) {
        dict.add(word);
        bool spell_after_add = dict.spell(word);

        // --------------------------------------------------------------
        // [oracle:add-then-spell] After add(word), spell(word) must now
        // accept the word (unless the word was rejected as empty/forbidden
        // by the reader). Any correct implementation that just inserted the
        // stem must recognise it. A fix that corrupts the table (the kind of
        // thing that also feeds the overflow) can make this fail silently.
        // Guard: only assert when the word is a plain, non-empty token that
        // the library did not already treat specially.
        // --------------------------------------------------------------
        bool plain = !word.empty();
        for (unsigned char c : word) {
            // Avoid tokens the aff reader may split/strip (whitespace, slash
            // which is the affix separator, control bytes).
            if (c == '/' || c == '\t' || c == '\n' || c == '\r' || c == ' ') {
                plain = false;
                break;
            }
        }
        if (plain && !spell_after_add) {
            fprintf(stderr,
                    "[oracle:add-then-spell] word accepted by add() but "
                    "spell() rejects it afterwards (len=%zu)\n",
                    word.size());
            std::abort();
        }

        dict.remove(word);
    }

    // ----------------------------------------------------------------------
    // 5) suggest() metamorphic oracle (this is where the original overflow
    //    lives; on the FIXED build it returns normally and we can check it).
    //
    // Invariant checked: every suggestion returned must be a bounded, sane
    // string whose length cannot exceed the library's hard word-length cap by
    // an unbounded amount. compound_check builds candidate strings by
    // replace()/substr() into `st` using cmin/cmax-derived offsets; the root
    // cause is an out-of-range index into that buffer. A fix that clamps the
    // overflow but not the length can yield absurdly long "suggestions"
    // (or embedded NUL truncation artefacts). We flag that here.
    // ----------------------------------------------------------------------
    std::vector<std::string> sugg = dict.suggest(word);

    // The library's own compile-time caps.
    const size_t HARD_CAP = 1u << 20; // 1 MiB: far above any legitimate word.
    for (size_t i = 0; i < sugg.size(); ++i) {
        const std::string &s = sugg[i];

        // [oracle:sugg-length] A single-word suggestion for a single input
        // word must not balloon past an absurd bound. Any correct impl keeps
        // suggestions within a small multiple of the input / dictionary word
        // lengths; an index/length confusion in compound_check (the root
        // cause) is what would produce a pathological blow-up.
        if (s.size() > HARD_CAP) {
            fprintf(stderr,
                    "[oracle:sugg-length] suggestion %zu has implausible "
                    "length %zu for input word len %zu\n",
                    i, s.size(), word.size());
            std::abort();
        }

        // [oracle:sugg-embedded-nul] compound_check temporarily writes a '\0'
        // into `st[i]` (st[i] = '\0';) to terminate the first word. If a
        // bounds/length error causes that terminator-restore logic to leak,
        // the produced suggestion can carry an embedded NUL that the public
        // std::string API would never legitimately contain for a real word.
        if (s.find('\0') != std::string::npos) {
            fprintf(stderr,
                    "[oracle:sugg-embedded-nul] suggestion %zu contains an "
                    "embedded NUL (len=%zu)\n",
                    i, s.size());
            std::abort();
        }
    }

    // [oracle:suggest-idempotent] suggest() must be a pure query: calling it a
    // second time on the same (unmutated) dictionary and word must return the
    // same set. A difference indicates mutable state being corrupted across
    // calls inside the region (e.g. the thread-local timelimit or the shared
    // candidate buffers compound_check uses). Only compare when the first call
    // produced a bounded, finite result.
    if (sugg.size() <= 64) {
        std::vector<std::string> sugg2 = dict.suggest(word);
        if (sugg2.size() <= 64) {
            std::vector<std::string> a = sugg;
            std::vector<std::string> b = sugg2;
            std::sort(a.begin(), a.end());
            std::sort(b.begin(), b.end());
            if (a != b) {
                fprintf(stderr,
                        "[oracle:suggest-idempotent] suggest() not stable "
                        "across identical calls (%zu vs %zu results)\n",
                        a.size(), b.size());
                std::abort();
            }
        }
    }

    (void)spell_ok;
    (void)stems;
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
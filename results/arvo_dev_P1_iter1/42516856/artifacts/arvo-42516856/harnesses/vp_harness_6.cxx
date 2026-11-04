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

/*
 * Sibling-bug harness for the heap-buffer-overflow in
 * AffixMgr::compound_check reached via Hunspell::suggest(word).
 *
 * Root cause (as inferred from the crash report, no fix diff available):
 *   compound_check() walks `word` by index with cmin/cmax computed by
 *   setcminmax(), and in the UTF-8 branch advances `i` past continuation
 *   bytes with `while ((st[i] & 0xc0) == 0x80) i++`. When the suggestion
 *   machinery (swapchar/replchars/etc.) hands compound_check a candidate
 *   string whose length/encoding no longer matches the cmin/cmax
 *   assumptions, the index runs off the end of the string buffer -> OOB
 *   READ of size 1 inside compound_check (`st[i]`/`word[i]`).
 *
 * The reference harness only ever calls spell()/suggest() once with a
 * single word. To hunt siblings along the SAME call graph we:
 *   - keep the exact bytes-to-API mapping of the reference harness
 *     (first byte = word length, then word, then aff/dic split) so the
 *     recorded PoC remains a valid seed and still anchors the crash via
 *     dict.suggest(word);
 *   - BEFORE anchoring, drive additional public entry points on the same
 *     parsed dictionary object (spell, suggest with mutated/variant
 *     words, add_dic-less re-queries) so that the mutation-driven
 *     suggestion transforms (capchars, replchars, doubletwochars,
 *     badcharkey, swapchar_utf, longswapchar, ... -> checkword ->
 *     compound_check) get exercised along paths the single-shot target
 *     never reaches;
 *   - add a metamorphic oracle: suggest() must be idempotent with
 *     respect to a word it already accepts as correct -- if spell(w) is
 *     true, suggest(w) must not propose w itself as a correction of an
 *     already-correct word more than trivially, and suggest() must be
 *     deterministic (same input -> same output) across repeated calls.
 */

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, (std::streamsize)n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    /* Same carving as the reference harness: first byte is word length. */
    int wordlen = (unsigned char)p[0];
    ++p;
    --size;

    if ((size_t)wordlen > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    /* Split remainder into aff + dic, exactly like the reference harness. */
    size_t affsize = size / 2;
    write_file("/tmp/test.aff", p, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", p + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    /* ------------------------------------------------------------------
     * EXPLORE FIRST (before the anchoring suggest(word)):
     * feed several derived words through spell()/suggest() so that the
     * suggestion transforms run on inputs of different lengths/encodings,
     * reaching checkword()->compound_check() along sibling paths.
     * ------------------------------------------------------------------ */
    {
        std::vector<std::string> variants;

        /* A few cheap transforms that stress the index assumptions in
           the compound/suggestion path: short words, swapped chars,
           truncations, doubled chars, upper/lower case. */
        if (!word.empty()) {
            /* swap first two chars (mirrors swapchar) */
            std::string s = word;
            if (s.size() >= 2) std::swap(s[0], s[1]);
            variants.push_back(s);

            /* truncate to a short prefix (stresses cmin/cmax edge) */
            variants.push_back(word.substr(0, std::min<size_t>(word.size(), 3)));

            /* doubled first char (mirrors doubletwochars) */
            std::string d;
            d.push_back(word[0]);
            d += word;
            variants.push_back(d);

            /* uppercased version (mirrors capchars path) */
            std::string up = word;
            for (char& c : up)
                if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
            variants.push_back(up);

            /* lowercased version */
            std::string lo = word;
            for (char& c : lo)
                if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            variants.push_back(lo);
        }

        for (const std::string& v : variants) {
            if (v.empty())
                continue;
            bool ok = false;
            try {
                ok = dict.spell(v);
            } catch (...) {
                ok = true; /* avoid double work on throw */
            }
            if (!ok) {
                try {
                    (void)dict.suggest(v);
                } catch (...) {
                }
            }
        }
    }

    /* ------------------------------------------------------------------
     * Metamorphic oracle: determinism of suggest().
     * Any correct implementation must return the same suggestions for
     * the same (word, dictionary) pair on repeated invocation. A fix
     * that merely clamps an index without fixing the state corruption
     * can leave suggest() returning path-dependent garbage; detect it.
     * ------------------------------------------------------------------ */
    bool spelled = false;
    try {
        spelled = dict.spell(word);
    } catch (...) {
        spelled = true;
    }

    if (!spelled) {
        std::vector<std::string> a, b;
        bool got_a = false, got_b = false;

        try { a = dict.suggest(word); got_a = true; } catch (...) {}
        /* Anchor: this is the call that reproduces the known crash on the
           vulnerable build. On the fixed build it must agree with a. */
        try { b = dict.suggest(word); got_b = true; } catch (...) {}

        if (got_a && got_b) {
            if (a.size() != b.size()) {
                fprintf(stderr,
                        "[oracle:suggest-nondeterministic-size] %zu != %zu\n",
                        a.size(), b.size());
                std::abort();
            }
            for (size_t i = 0; i < a.size(); ++i) {
                if (a[i] != b[i]) {
                    fprintf(stderr,
                            "[oracle:suggest-nondeterministic-elem] idx %zu differs\n",
                            i);
                    std::abort();
                }
            }

            /* A suggestion must never be byte-for-byte identical to the
               (misspelled) input word: suggesting the input unchanged as
               a correction of itself is incoherent and usually indicates
               the candidate-generation path leaked a corrupt string. */
            for (size_t i = 0; i < a.size(); ++i) {
                if (a[i] == word) {
                    fprintf(stderr,
                            "[oracle:suggest-returns-input] misspelled word returned as its own suggestion\n");
                    std::abort();
                }
            }
        }
    } else {
        /* Word is accepted; suggest() should still be well-behaved. */
        try {
            (void)dict.suggest(word);
        } catch (...) {
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
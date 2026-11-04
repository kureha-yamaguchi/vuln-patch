/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the heap-buffer-overflow in
 * AffixMgr::compound_check reached via Hunspell::suggest -> SuggestMgr::suggest
 * -> swapchar -> testsug -> checkword -> compound_check.
 *
 * Root cause: compound_check indexes into `st`/`word` (st[i], word.compare(i,...))
 * using offsets derived from setcminmax / checkcpdtable pattern replacement that
 * can walk past the string bounds. The crashing word is a *copy* made in
 * SuggestMgr::suggest (candidate string), mutated by swapchar et al, then passed
 * down. The fix did not change compound_check, so any word that drives the
 * compound-check offset arithmetic out of range is a sibling.
 *
 * Strategy: keep the reference harness's bytes->API mapping intact (so the
 * recorded PoC remains a valid seed: first byte = word length, then the word,
 * then the aff/dic split), then diverge by driving the SAME parsed dictionary
 * state through additional public entry points (spell + suggest for several
 * variant words) so the fuzzer can explore more compound-check call paths.
 */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, static_cast<std::streamsize>(n));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // --- Same carving as the reference harness (keeps PoC seed valid) ---
    int wordlen = data[0];              // first byte = length of the word
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, static_cast<size_t>(wordlen));
    data += wordlen;
    size -= static_cast<size_t>(wordlen);

    // Remainder split into aff / dic halves, exactly like the reference harness.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- Anchor: the exact behaviour the reference harness drives ---
    // spell() then suggest() on the carved word. This reaches
    // HunspellImpl::suggest -> SuggestMgr::suggest -> ... -> compound_check.
    if (!dict.spell(word)) {
        std::vector<std::string> s = dict.suggest(word);
        (void)s;
    }

    // --- Explore: drive the SAME parsed dictionary state through additional
    // suggest() call paths with variant words. Each variant is a different way
    // of shaping the string that SuggestMgr::suggest copies and mutates before
    // feeding compound_check, i.e. a different chance to violate the same
    // offset-bounds assumption in compound_check. We always call suggest()
    // directly (not guarded by spell()) so the vulnerable path is exercised
    // even when spell() happens to accept the variant. ---

    // Guard against pathologically long words (the internal MAXWORD* checks
    // bail out, but keep variant generation cheap).
    if (!word.empty() && word.size() < 20000) {
        // 1) The word with a trailing dot (abbv path in suggest_internal).
        {
            std::string w = word;
            w.push_back('.');
            std::vector<std::string> s = dict.suggest(w);
            (void)s;
        }

        // 2) Adjacent-swap variants explicitly (mirror swapchar's mutation,
        //    but as whole fresh suggest() calls so compound_check sees them as
        //    first-word candidates too).
        {
            std::string w = word;
            std::swap(w[0], w[w.size() - 1]);
            std::vector<std::string> s = dict.suggest(w);
            (void)s;
        }

        // 3) Duplicate the word (compound two-word / COMPOUND pattern paths).
        {
            std::string w = word + word;
            if (w.size() < 20000) {
                std::vector<std::string> s = dict.suggest(w);
                (void)s;
            }
        }

        // 4) Prepend/append bytes so checkcpdtable pattern3 offset arithmetic
        //    (word.compare(i, ...) / substr(soldi + pattern3.size())) runs with
        //    shifted boundaries.
        {
            std::string w = "." + word;
            std::vector<std::string> s = dict.suggest(w);
            (void)s;
        }

        // 5) Re-entrant use: call suggest() twice on the same object to catch
        //    stale-state / thread-local timelimit assumptions in compound_check.
        {
            std::vector<std::string> s = dict.suggest(word);
            (void)s;
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
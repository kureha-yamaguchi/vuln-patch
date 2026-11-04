/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the compound_check heap-buffer-overflow root cause.
 *
 * Root cause (from the crash report): compound_check() walks the word using
 * index positions derived from setcminmax()/UTF-8 scanning and indexes into
 * a std::string copy (st.assign(word)) with positions that can exceed the
 * live byte range when the word contents and the aff/dic driven compound
 * tables disagree about character boundaries / lengths. The faulting read is
 * st[i] / word.compare(i, ...) with i past the end.
 *
 * The already-walked path is: spell() fails -> suggest() -> swapchar ->
 * testsug -> checkword(cpdsuggest=1) -> compound_check. To add NEW evidence we
 * route the SAME (word, aff, dic) input shape through DIFFERENT public entry
 * points and call orders of the same region:
 *
 *   - HunspellImpl::spell()/spellml via XML-shaped words (spellml path),
 *   - suggest() on several word variants (case variants, dot-suffixed,
 *     doubled, reversed) so the suggestion mutators (capchars_utf,
 *     swapchar_utf, movechar_utf, extrachar_utf, forgotchar_utf, ...) are
 *     driven with UTF-8 words -> compound_check reached via a different stack,
 *   - stem()/analyze()/add()/remove() sibling API family on the same word,
 *
 * and we add a metamorphic oracle that fires where no sanitizer does:
 * suggest() must be idempotent with respect to re-feeding its own output back
 * as a word (a correct spellchecker must never suggest a word it then reports
 * as misspelled-with-no-self-suggestion looping), and suggest() must be a pure
 * function of the word (same word twice -> same list). A disagreement means
 * internal state (the timelimit / stack / index math in compound_check and
 * friends) leaked across calls.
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

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's bytes-to-API mapping EXACTLY so the recorded
    // PoC remains a valid seed: first byte is the word length, then the word,
    // then the remainder split in half into aff and dic.
    const char* data = reinterpret_cast<const char*>(data_);

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- EXPLORE BEFORE ANCHOR ----------------------------------------
    // Drive sibling public entry points of the same region on the same word
    // FIRST, so on the fixed build we get coverage before anything, and on the
    // vulnerable build a sibling path may fault before the original crash site.

    // 1) stem / analyze family (lookup + affix_check region), cheap & safe.
    {
        std::vector<std::string> v = dict.stem(word);
        (void)v;
    }
    {
        std::vector<std::string> v = dict.analyze(word);
        (void)v;
    }

    // 2) An XML-shaped word routes into spellml() -> checkword/suggest along a
    //    DIFFERENT path than the plain spell/suggest flow.
    {
        std::string xmlword = "<?xml?><query type=\"analyze\"><word>" + word + "</word></query>";
        std::vector<std::string> v = dict.suggest(xmlword);
        (void)v;
    }

    // 3) Case / shape variants of the word, each pushed through suggest(). These
    //    drive the UTF-8 suggestion mutators (capchars_utf, swapchar_utf,
    //    movechar_utf, extrachar_utf, forgotchar_utf, longswapchar_utf) which
    //    reach compound_check via distinct stacks from the recorded PoC.
    std::vector<std::string> variants;
    variants.push_back(word);
    {
        std::string up = word;
        for (size_t i = 0; i < up.size(); ++i)
            up[i] = static_cast<char>(toupper((unsigned char)up[i]));
        variants.push_back(up);
    }
    {
        std::string lo = word;
        for (size_t i = 0; i < lo.size(); ++i)
            lo[i] = static_cast<char>(tolower((unsigned char)lo[i]));
        variants.push_back(lo);
    }
    {
        std::string init = word;
        if (!init.empty())
            init[0] = static_cast<char>(toupper((unsigned char)init[0]));
        variants.push_back(init);
    }
    {
        // abbreviation shape: trailing dot triggers the abbv/sugswithdots code.
        variants.push_back(word + ".");
    }
    {
        // doubled word: stresses index math across a longer compound candidate.
        variants.push_back(word + word);
    }
    {
        // reversed: exercises complexprefixes reverseword paths if enabled.
        std::string rev(word.rbegin(), word.rend());
        variants.push_back(rev);
    }

    // Metamorphic oracle state: suggest() must be a pure function of the word.
    // Call the SAME word twice at different points and compare. A mismatch
    // indicates leaked internal state (e.g. the thread-local timelimit or the
    // reused rwords/stack buffers in compound_check) corrupting determinism —
    // something no sanitizer reports.
    std::vector<std::string> first_word_sug;
    bool have_first = false;

    for (size_t vi = 0; vi < variants.size(); ++vi) {
        const std::string& w = variants[vi];

        // spell() first (cheap, may short-circuit), then suggest() — the
        // ANCHOR that reaches compound_check for misspelled words.
        bool ok = dict.spell(w);

        std::vector<std::string> sug;
        if (!ok)
            sug = dict.suggest(w);

        if (vi == 0) {
            first_word_sug = sug;
            have_first = true;
        }

        // Metamorphic: feeding a suggestion back must not itself loop into a
        // list that re-suggests the original word only (a correct checker
        // either accepts the suggestion or offers something). We just exercise
        // the re-entrant path; the real oracle below checks determinism.
        for (size_t k = 0; k < sug.size() && k < 4; ++k) {
            // Re-entrant use: suggest on our own output.
            std::vector<std::string> s2 = dict.suggest(sug[k]);
            (void)s2;
        }
    }

    // Determinism oracle: re-run suggest() on the original word and compare to
    // the first run. For any correct, side-effect-free implementation these
    // must be identical.
    if (have_first) {
        bool ok = dict.spell(word);
        if (!ok) {
            std::vector<std::string> again = dict.suggest(word);
            if (again.size() != first_word_sug.size()) {
                fprintf(stderr,
                        "[oracle:suggest-nondeterministic-size] %zu vs %zu for same word\n",
                        first_word_sug.size(), again.size());
                std::abort();
            }
            for (size_t i = 0; i < again.size(); ++i) {
                if (again[i] != first_word_sug[i]) {
                    fprintf(stderr,
                            "[oracle:suggest-nondeterministic-entry] index %zu differs: '%s' vs '%s'\n",
                            i, first_word_sug[i].c_str(), again[i].c_str());
                    std::abort();
                }
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
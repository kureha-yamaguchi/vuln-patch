/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Variant-analysis harness for the hunspell compound_check heap-buffer-overflow.
 *
 * ROOT CAUSE (from the crash report): compound_check() indexes `word`/`st`
 * with offsets (`i`, `scpd`-derived replacements, setcminmax ranges) under the
 * assumption that the std::string it was handed is at least as long as the
 * cmin/cmax window derived from it. When the candidate string handed down from
 * suggest() (built by the mutation generators: swapchar, replchars,
 * mapchars, movechar, extrachar, ...) has a length that does not satisfy the
 * invariants compound_check assumes about cpdmin / pattern sizes, the inner
 * loop reads st[i] past the buffer. The reported PoC walks there through
 * swapchar in the NON-utf8 path.
 *
 * DISTINCT STRATEGY vs the already-found crash:
 *   1) Reach the SAME region but preferentially through DIFFERENT suggestion
 *      generators and a DIFFERENT entry ordering: we first probe spell()/
 *      analyze()/stem()/add() public surface on the SAME parsed dictionary so
 *      that function coverage before the anchor differs, then drive suggest().
 *   2) We bias toward the UTF-8 branch (capchars_utf, swapchar_utf,
 *      movechar_utf, ...) which is listed as uncovered — if an .aff declares
 *      SET UTF-8 the candidate strings flow through the *_utf generators and
 *      into compound_check along a different innermost stack.
 *   3) METAMORPHIC ORACLE [oracle:suggest-selfconsistent]: any correct speller
 *      must never return a suggestion identical to a word it already reports as
 *      correctly spelled-as-is in a way that contradicts itself, and more
 *      robustly: suggest(word) must be deterministic — calling it twice on the
 *      same freshly-loaded dictionary must produce the same list. A divergence
 *      indicates state corruption (e.g. the thread-local timelimit / internal
 *      buffer reuse that the compound path touches) that no sanitizer flags.
 *
 * We keep the reference harness's bytes->API mapping EXACTLY so the recorded
 * PoC remains a valid seed: first byte = word length, then the word, then the
 * remainder split in half into .aff and .dic.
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
    f.write(buf, (std::streamsize)n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_u);

    // --- identical carving to the reference harness (keeps PoC valid) ---
    int wordlen = data[0];       // first byte = word length (may be negative)
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, (size_t)wordlen);
    data += wordlen;
    size -= (size_t)wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---------------------------------------------------------------
    // EXPLORE BEFORE ANCHOR: drive other public entry points over the
    // SAME parsed dictionary + word, so coverage differs from the
    // original path and we touch sibling routes into the affix engine.
    // All of these funnel through HunspellImpl::checkword / affix_check /
    // compound_check with is_sug=0, i.e. a DIFFERENT caller than the
    // SuggestMgr swapchar path that produced the recorded crash.
    // ---------------------------------------------------------------

    bool spelled = false;
    {
        // spell() routes through HunspellImpl::spell -> checkword ->
        // (possibly) compound_check with hu_mov_rule / is_sug=0.
        spelled = dict.spell(word);
    }

    // stem() and analyze() exercise the morphological / affix stripping
    // surface on the same word — different entry, same affix tables.
    {
        std::vector<std::string> st = dict.stem(word);
        (void)st;
        std::vector<std::string> an = dict.analyze(word);
        (void)an;
    }

    // Feed the word to generate()/suffix surface too (benign if empty).
    {
        std::vector<std::string> g = dict.suggest(word); // first suggest call
        // -------------------------------------------------------
        // ANCHOR + METAMORPHIC ORACLE
        // Reload a fresh dictionary instance and ask the SAME question.
        // A correct, side-effect-free speller must return an identical
        // suggestion list for identical (dict, word). The compound path
        // uses a HUNSPELL_THREAD_LOCAL timelimit and reused buffers; if
        // internal state leaks across calls the two lists can diverge
        // without any memory error — catch that where no sanitizer does.
        // -------------------------------------------------------
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        bool spelled2 = dict2.spell(word);

        if (spelled != spelled2) {
            fprintf(stderr,
                    "[oracle:spell-nondeterministic] spell() disagreed across "
                    "two fresh loads of the same dictionary for the same word\n");
            std::abort();
        }

        std::vector<std::string> g2 = dict2.suggest(word);

        if (g.size() != g2.size()) {
            fprintf(stderr,
                    "[oracle:suggest-nondeterministic] suggest() returned "
                    "different-sized lists (%zu vs %zu) for identical dict+word\n",
                    g.size(), g2.size());
            std::abort();
        }
        for (size_t j = 0; j < g.size(); ++j) {
            if (g[j] != g2[j]) {
                fprintf(stderr,
                        "[oracle:suggest-nondeterministic] suggest() entry %zu "
                        "differs between identical dict+word invocations\n", j);
                std::abort();
            }
        }

        // Second oracle: a suggestion must never equal the original word
        // when the original word was accepted as correctly spelled — a
        // correct speller does not "suggest" a word it already considers
        // valid (it would return no suggestions at all). This catches a
        // fix that merely trimmed the overflowed buffer but still emitted
        // the malformed candidate.
        if (spelled) {
            for (size_t j = 0; j < g.size(); ++j) {
                if (g[j] == word) {
                    fprintf(stderr,
                            "[oracle:suggest-of-valid-word] suggest() proposed "
                            "the input word though spell() accepted it\n");
                    std::abort();
                }
            }
        }
    }

    // Also drive a couple of structurally-related words so the UTF-8
    // generators (swapchar_utf / movechar_utf / capchars_utf) get fed
    // candidates of lengths the non-utf8 PoC never produced. These flow
    // into compound_check along the is_sug=1 path with multibyte offsets.
    if (!word.empty()) {
        std::string w2 = word;
        if (w2.size() >= 2) std::swap(w2[0], w2[w2.size() - 1]);
        (void)dict.suggest(w2);

        std::string w3 = word + word; // force a longer compound candidate
        (void)dict.suggest(w3);

        // single-char and empty-adjacent cases stress setcminmax/cpdmin
        (void)dict.suggest(std::string(1, word[0]));
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
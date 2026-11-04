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

// Keep the reference harness's bytes-to-API mapping exactly so the recorded PoC
// stays a valid seed:
//   data[0] = wordlen, then `word`, then the rest split into aff/dic halves.
//
// Then DIVERGE: instead of the plain `if (!spell) suggest` path the reference
// harness takes, we drive the SAME parsed dictionary state through a different
// set of public entry points and call orders (analyze, stem, add_with_affix,
// repeated suggest/spell on transformed words), and add metamorphic oracles
// that no sanitizer performs. The goal is to reach the compound_check /
// suggest region along a DIFFERENT stack, or to catch a wrong-output bug.

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // ---- carve exactly like the reference harness ----
    int wordlen = data[0];       // signed char semantics preserved as in reference
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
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
    // EXPLORE BEFORE WE ANCHOR.
    // Exercise sibling public entry points on the parsed dictionary using
    // the same `word`. These route into the affix/compound machinery along
    // stacks the reference harness never takes (analyze/stem/add_with_affix),
    // so any fault here is a sibling of the compound_check overread.
    // ---------------------------------------------------------------

    // 1) analyze + stem: these walk affix_check / compound machinery too.
    {
        std::vector<std::string> analysis = dict.analyze(word);
        std::vector<std::string> stems = dict.stem(word);

        // Metamorphic oracle: stem() derived from analyze() morphology should
        // never produce entries longer than analyze() claims to understand;
        // more importantly, stem(analyze-result) must be self-consistent:
        // stemming an already-returned stem must not expand the word set
        // without bound (idempotence-ish sanity on a correct implementation).
        std::vector<std::string> stems2 = dict.stem(analysis);
        // No strict equality is guaranteed, but a correct implementation must
        // not return a stem that is byte-identical to the input yet flagged by
        // spell() as unknown AND by stem() as having a root -- that internal
        // disagreement would indicate a corrupted hentry read.
        for (size_t i = 0; i < stems.size(); ++i) {
            if (stems[i] == word) {
                // word is its own stem => it must be a recognised dictionary form
                // OR spell() must agree it is at least analyzable.
                bool sp = dict.spell(word);
                if (!sp && analysis.empty()) {
                    fprintf(stderr,
                        "[oracle:stem-self-root] word is its own stem yet "
                        "unspellable and unanalyzable\n");
                    std::abort();
                }
            }
        }
        (void)stems2;
    }

    // 2) add_with_affix / add then re-query: exercises runtime dictionary
    //    mutation paths that feed back into affix tables used by compound_check.
    if (!word.empty()) {
        // Use a slice of the word as an example word for affix generation.
        std::string example = word.substr(0, word.size() / 2);
        if (!example.empty()) {
            dict.add_with_affix(word, example);
            // After adding, the word should now be spellable (a correct impl
            // that accepted the add must recognise it). If not, and it crashes
            // downstream in suggest below, the stack differs from the original.
            bool sp_after = dict.spell(word);
            (void)sp_after;
        }
    }

    // ---------------------------------------------------------------
    // ANCHOR: drive the original suggest() path, but through transformed
    // words so the stack into compound_check differs from the known PoC path.
    // The first (PoC) input still reaches the known crash; mutations explore.
    // ---------------------------------------------------------------

    if (!dict.spell(word)) {
        std::vector<std::string> sugg = dict.suggest(word);

        // Metamorphic oracle on suggest(): every returned suggestion must,
        // per the contract, be a word the checker considers spellable (that
        // is the whole point of a suggestion). A suggestion that spell()
        // rejects indicates the suggestion machinery emitted a candidate it
        // could not validate -- a hallmark of reading past a hentry/string
        // boundary while building candidates in compound_check/checkword.
        for (size_t i = 0; i < sugg.size(); ++i) {
            const std::string& cand = sugg[i];
            if (cand.empty())
                continue;
            if (cand.find(' ') != std::string::npos)
                continue; // two-word suggestions are checked differently
            if (!dict.spell(cand)) {
                fprintf(stderr,
                    "[oracle:suggest-unspellable] suggest() returned a "
                    "candidate rejected by spell()\n");
                std::abort();
            }
        }

        // Re-entrant exploration: feed each suggestion back into suggest().
        // This is a different call sequence than the reference harness and
        // can reach compound_check with distinct `word` shapes / lengths,
        // stressing the same cmin/cmax/setcminmax assumptions on a new path.
        size_t limit = sugg.size() < 4 ? sugg.size() : 4;
        for (size_t i = 0; i < limit; ++i) {
            if (sugg[i].empty())
                continue;
            if (!dict.spell(sugg[i]))
                dict.suggest(sugg[i]);
        }
    } else {
        // Even for spellable words, still drive suggest() on an augmented
        // variant to reach the compound path along an alternate branch
        // (abbreviation handling / trailing dot path inside suggest_internal).
        std::string dotted = word;
        dotted.push_back('.');
        dict.suggest(dotted);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
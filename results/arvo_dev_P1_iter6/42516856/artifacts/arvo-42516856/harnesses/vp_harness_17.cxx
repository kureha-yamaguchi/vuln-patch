#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// H6: drive the morphological-analysis twin of compound_check
// (AffixMgr::compound_check_morph) via Hunspell::analyze / Hunspell::stem,
// a route no accepted harness exercises, and add a metamorphic oracle on
// the determinism/consistency of the morphological analysis so that even
// when no sanitizer trap fires we can report a logical disagreement.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    // --- EXACT reference byte-to-API mapping (keeps the PoC valid) ---
    const char* data = reinterpret_cast<const char*>(data8);
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }
    {
        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- NEW ROUTE FIRST: morphological analysis path (H6) ---
    // analyze() -> HunspellImpl::analyze -> ... -> compound_check_morph,
    // the morphological twin of compound_check with the same unchecked
    // i / cmin / cmax / pattern3 indexing against the candidate word.
    // Run these BEFORE touching suggest so that on the fixed build the
    // whole exploration runs even though the original overflow is gone.
    std::vector<std::string> morph1 = dict.analyze(word);
    std::vector<std::string> stems1 = dict.stem(word);

    // stem() can also take a vector of morph results; feed morph1 back in,
    // driving a second, re-entrant pass through the morphological machinery.
    std::vector<std::string> stems2 = dict.stem(morph1);

    // --- METAMORPHIC ORACLE: analysis must be deterministic ---
    // Any correct implementation returns the same analysis for the same
    // word and the same loaded dictionary. Repeat the call and compare.
    std::vector<std::string> morph2 = dict.analyze(word);
    if (morph1.size() != morph2.size()) {
        fprintf(stderr,
                "[oracle:analyze-nondeterministic] size %zu != %zu for same word\n",
                morph1.size(), morph2.size());
        std::abort();
    }
    for (size_t i = 0; i < morph1.size(); ++i) {
        if (morph1[i] != morph2[i]) {
            fprintf(stderr,
                    "[oracle:analyze-nondeterministic] element %zu differs\n", i);
            std::abort();
        }
    }

    // stem() must likewise be deterministic.
    std::vector<std::string> stems1b = dict.stem(word);
    if (stems1.size() != stems1b.size()) {
        fprintf(stderr,
                "[oracle:stem-nondeterministic] size %zu != %zu for same word\n",
                stems1.size(), stems1b.size());
        std::abort();
    }
    for (size_t i = 0; i < stems1.size(); ++i) {
        if (stems1[i] != stems1b[i]) {
            fprintf(stderr,
                    "[oracle:stem-nondeterministic] element %zu differs\n", i);
            std::abort();
        }
    }

    // --- ORACLE: analysis implies recognition ---
    // If the morphological analyzer produced at least one analysis for the
    // word, the word must be considered spellable by spell(): a word the
    // dictionary can morphologically decompose cannot simultaneously be
    // reported as misspelled. A disagreement is a real logic fault.
    if (!morph1.empty()) {
        bool ok = dict.spell(word);
        if (!ok) {
            fprintf(stderr,
                    "[oracle:analyze-vs-spell] analyze() produced %zu results "
                    "but spell() rejects the word\n", morph1.size());
            std::abort();
        }
    }

    // --- ANCHOR LAST: keep the original suggest route reachable so the ---
    // recorded PoC still drives the known entry; on the vulnerable build
    // the morphological route above already ran first.
    if (!dict.spell(word))
        dict.suggest(word);

    (void)stems2;
    return 0;
}
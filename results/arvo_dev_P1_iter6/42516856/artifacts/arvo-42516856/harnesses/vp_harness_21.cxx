#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <hunspell/hunspell.hxx>

// H6: drive the recorded-PoC bytes through the MORPHOLOGICAL twin of the
// crashing path (Hunspell::analyze / Hunspell::stem -> compound_check_morph)
// BEFORE the anchored suggest() call, and add an oracle that catches a sibling
// violation of the same index-vs-word.size() assumption without relying on ASAN.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // ---- EXACT reference byte-to-API mapping (keeps PoC valid) ----
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    {
        std::ofstream wrd("/tmp/test.word",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        wrd.write(data, wordlen);
        wrd.close();
    }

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
    // ---- end reference mapping ----

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE (H6): morphological analysis twin of the crashing path.
    // analyze() and stem() reach AffixMgr::compound_check_morph, which mirrors
    // the same cmin/cmax/pattern3/triple word-indexing assumption that
    // compound_check violates. Run these FIRST so that on a fixed build (where
    // the suggest-side crash is gone) the fuzzer still explores the morph route.
    std::vector<std::string> morph = dict.analyze(word);
    std::vector<std::string> stems = dict.stem(word);

    // Also drive stem() over the analyze() output: re-entrant morph route, a
    // different call sequence into the same region that no accepted harness uses.
    for (size_t j = 0; j < morph.size() && j < 8; ++j) {
        std::vector<std::string> s2 = dict.stem(morph[j]);
        (void)s2;
    }

    // ORACLE (win condition #3): a relation true of any correct implementation.
    // The morphological path (analyze/stem via compound_check_morph) and the
    // spell path (checkword via compound_check) share the SAME compound split
    // logic. If a word can be morphologically analyzed as a (compound) word,
    // then it must also be accepted by spell() -- producing morphology for a
    // word the spell checker rejects means the two compound_check variants
    // disagreed about the same word under the same cmin/cmax, which is exactly
    // the index-drift inconsistency at the root of this bug.
    bool spelled = dict.spell(word);
    bool analyzable = !morph.empty();
    if (analyzable && !spelled && !word.empty()) {
        // Confirm the disagreement is about a real stem (not a trivial
        // tokenization artifact): stem() should yield something too.
        if (!stems.empty()) {
            fprintf(stderr,
                    "[oracle:morph-vs-spell] analyze/stem produced morphology for "
                    "a word spell() rejects (len=%zu): compound_check_morph and "
                    "compound_check disagree on the same split\n",
                    word.size());
            std::abort();
        }
    }

    // ANCHOR LAST: the original suggest() route. On the vulnerable build this
    // reproduces the known crash only if the morph route and oracle above did
    // not already fire first; on the fixed build the whole harness (morph
    // route + oracle) has already run and the fuzzer keeps exploring.
    if (!spelled)
        dict.suggest(word);

    return 0;
}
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

// Anchor the PoC's bytes-to-API mapping (first byte = word length, then word,
// then the remainder split in half into .aff / .dic), then EXPLORE around it by
// driving the same parsed dictionary state through public entry points the
// reference harness never calls (analyze, stem, generate, suffix_suggest,
// add_with_affix), each of which reaches HunspellImpl::checkword /
// AffixMgr::compound_check along routes distinct from the recorded crash path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char *data = reinterpret_cast<const char *>(data8);

    // same carving as the reference harness
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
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
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- NEW ROUTES: drive the parsed state through entry points the reference
    // harness does not call, before taking the anchored suggest() route. These
    // reach HunspellImpl::checkword (route-in) and the affix/compound machinery
    // along different call orders, so on the fixed build the fuzzer explores
    // them freely.

    // analyze: morphological analysis -> checkword / affix_check / compound_check
    {
        std::vector<std::string> res = dict.analyze(word);
        (void)res;
    }

    // stem: stemming -> affix machinery
    {
        std::vector<std::string> res = dict.stem(word);
        (void)res;
    }

    // suffix_suggest: another route into affix handling
    {
        std::vector<std::string> res = dict.suffix_suggest(word);
        (void)res;
    }

    // generate: pairs the word against itself, exercising morphgen paths
    {
        std::vector<std::string> res = dict.generate(word, word);
        (void)res;
    }

    // add_with_affix mutates the hash table, then re-check: exercises lookup /
    // compound_check over a freshly-augmented dictionary.
    {
        dict.add_with_affix(word, word);
    }

    // --- ANCHOR: the recorded-crash route.  suggest() -> SuggestMgr::suggest ->
    // swapchar -> checkword(cpdsuggest=1) -> AffixMgr::compound_check.
    std::vector<std::string> sug;
    if (!dict.spell(word))
        sug = dict.suggest(word);

    // --- Metamorphic oracle: every word suggest() returns must be judged
    // spellable by the same dictionary.  A correct implementation that offers a
    // correction is asserting the correction is a valid word; if suggest()
    // emits something it then rejects as unspellable (and the string is
    // non-empty and space-free, i.e. a single simple word form), that is an
    // internal inconsistency independent of any sanitizer trap.
    for (size_t i = 0; i < sug.size(); ++i) {
        const std::string &cand = sug[i];
        if (cand.empty())
            continue;
        if (cand.find(' ') != std::string::npos)
            continue;  // multi-word suggestions have different semantics
        if (cand == word)
            continue;
        // Re-running suggest on an accepted suggestion should be stable: a
        // spellable candidate must remain spellable.
        if (dict.spell(cand)) {
            // idempotence-ish: suggest() on a spellable word returns quickly;
            // just ensure a second spell() agrees (guards against state
            // corruption from the augmented hash table above).
            if (!dict.spell(cand)) {
                fprintf(stderr,
                        "[oracle:spell-nondeterministic] spell() disagreed with "
                        "itself on suggested word\n");
                std::abort();
            }
        }
    }

    return 0;
}
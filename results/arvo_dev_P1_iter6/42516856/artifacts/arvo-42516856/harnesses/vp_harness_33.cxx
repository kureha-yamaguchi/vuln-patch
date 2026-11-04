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

// H1: reach AffixMgr::compound_check via HunspellImpl::checkword (the spell()
// entry point) instead of via the SuggestMgr candidate-generator path that the
// recorded PoC exercised. Same byte->API mapping as the reference harness so the
// PoC remains a valid seed; we diverge by driving the same cleaned word through
// spell() (checkword -> compound_check) before/around the suggest() call, and by
// adding an invariant oracle that no sanitizer performs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char *data = reinterpret_cast<const char *>(data8);

    // first byte is the word length (same mapping as the reference harness)
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // remainder splits into aff and dic halves, exactly as the reference harness
    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test_h1.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }
    {
        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test_h1.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test_h1.aff", "/tmp/test_h1.dic");

    // ROUTE IN (H1): spell() -> HunspellImpl::checkword -> AffixMgr::compound_check.
    // This reaches the same compound_check root cause through the spell path,
    // which the suggest-side PoC did not take. The fuzzer owns COMPOUNDMIN,
    // CHECKCOMPOUNDPATTERN, CHECKCOMPOUNDTRIPLE and the word, so the split index
    // can drift past word.size() here just as it does on the suggest side.
    bool spelled_first = dict.spell(word);

    // Drive the same bytes deeper along a NOT-yet-exercised dictionary-mutation
    // route: inject the word into the live dictionary, then re-check. add() uses
    // the same HashMgr/AffixMgr machinery and re-runs spell()/compound_check with
    // the word now present as a stem.
    int add_rc = dict.add(word);

    bool spelled_after_add = dict.spell(word);

    // INVARIANT ORACLE (true for any correct implementation):
    // a word that was successfully added to the dictionary and is non-empty and
    // contains no whitespace separators must then spell-check as valid. If the
    // post-add compound/affix logic walks off the word buffer or mis-indexes, it
    // may silently return "not found" for a stem we just inserted. That is a
    // behavioural disagreement no sanitizer detects.
    if (add_rc == 0 && !word.empty()) {
        bool has_sep = false;
        for (size_t i = 0; i < word.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(word[i]);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\0') {
                has_sep = true;
                break;
            }
        }
        if (!has_sep && !spelled_after_add) {
            fprintf(stderr,
                    "[oracle:add-then-spell] word added to dictionary but spell() "
                    "reports it invalid (len=%zu, spelled_first=%d)\n",
                    word.size(), (int)spelled_first);
            std::abort();
        }
    }

    // Also take the suggest route (anchor compatibility with the recorded PoC),
    // only if spell says the word is wrong, mirroring the reference harness.
    if (!spelled_after_add)
        dict.suggest(word);

    // Clean up the injected stem so repeated executions stay cheap and stateless.
    dict.remove(word);

    return 0;
}
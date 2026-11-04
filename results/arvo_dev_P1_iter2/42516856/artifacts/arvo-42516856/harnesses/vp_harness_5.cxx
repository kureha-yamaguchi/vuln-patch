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

// Open a NEW route into AffixMgr::compound_check: the crash corpus reaches it
// via SuggestMgr (the suggest() path). compound_check is ALSO called directly
// from HunspellImpl::checkword, which is driven by Hunspell::spell(). By
// driving the same fuzzed word+dictionary through spell() first (direct
// compound_check caller) and then through the other public entry points
// (suffix_suggest, analyze, stem, add/remove) that re-parse the same state,
// we exercise compound_check along callers the suggest-only harness never hits,
// while still ending on suggest() to anchor the known crash site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char *data = reinterpret_cast<const char *>(data8);

    // Same bytes-to-API mapping as the reference harness so the recorded PoC
    // remains a valid seed.
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split remainder into aff and dic, exactly as the reference harness does.
    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE: drive the fuzzed word into compound_check via spell() ----
    // Hunspell::spell -> HunspellImpl::spell -> HunspellImpl::checkword ->
    // AffixMgr::compound_check : a DIFFERENT caller of compound_check than the
    // suggest/SuggestMgr::checkword path that the existing harness covers.
    bool spelled = dict.spell(word);

    // Sibling entry points that re-run the affix/compound machinery over the
    // same parsed dictionary state with the same input word. These funnel the
    // bytes through additional analysis paths (affix_check, suffix_check,
    // defcpd_check, cpd* checks) that are reachable from the same region but
    // not driven by the suggest-only harness.
    {
        std::vector<std::string> res;
        dict.analyze(res, word);
    }
    {
        std::vector<std::string> res;
        dict.stem(res, word);
    }
    {
        // suffix_suggest is another public entry into the affix region.
        std::vector<std::string> res;
        dict.suffix_suggest(res, word);
    }

    // Mutate the dictionary state at runtime, then re-run spell(): add_with_affix
    // and add/remove change the hash manager contents, so the subsequent
    // compound_check sees a different stem set over the same index arithmetic.
    if (!word.empty()) {
        dict.add(word);
        // add_with_affix uses the fuzzed word as an example form.
        dict.add_with_affix(word, word);
        dict.spell(word);
        dict.remove(word);
    }

    // ---- ANCHOR: reproduce the known crash site via suggest() ----
    // Keep the original ordering intent of the reference harness (suggest when
    // spell fails) but always exercise suggest() so the anchored route is taken
    // on both vulnerable and fixed builds.
    if (!spelled) {
        dict.suggest(word);
    } else {
        // Even when it spells, run suggest on a slightly perturbed word so the
        // suggest-side compound_check path is still exercised on the fixed build.
        std::string w2 = word;
        if (w2.size() >= 2)
            std::swap(w2[0], w2[1]);
        dict.suggest(w2);
    }

    return 0;
}
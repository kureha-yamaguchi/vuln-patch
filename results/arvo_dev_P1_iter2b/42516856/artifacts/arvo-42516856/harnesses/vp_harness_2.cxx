#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// Anchor the recorded PoC byte-mapping EXACTLY as the reference harness:
//   data[0]            = word length
//   next 'wordlen'     = the word fed to spell/suggest
//   remainder          = split in half into .aff and .dic
// Then EXPLORE: drive the same parsed dictionary through additional public
// entry points and word variants, so that on the fixed build the whole
// harness runs and the fuzzer explores new routes into the
// suggest -> SuggestMgr::suggest -> checkword -> compound_check region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char *data = reinterpret_cast<const char *>(u8data);

    // first byte as len of following word (same as reference harness)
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

    // split the rest into aff and dic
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

    // ---- EXPLORE: re-enter the checkword / affix region via public entry
    //      points the generic harness never uses, BEFORE the anchored call. ----

    // 1) analyze(): routes into HunspellImpl::checkword -> AffixMgr::compound_check
    //    along a different dispatch than suggest_internal's suggestion loops.
    {
        std::vector<std::string> res = dict.analyze(word);
        (void)res;
    }

    // 2) stem(): another public morphological path through affix_check /
    //    compound_check with a distinct caller context.
    {
        std::vector<std::string> res = dict.stem(word);
        (void)res;
    }

    // 3) add()/remove(): mutate the runtime dictionary so the lookup tables
    //    compound_check consults differ from the parsed-only state, exercising
    //    the same index assumptions with a different hentry population.
    if (!word.empty()) {
        dict.add(word);
    }

    // 4) Drive several WORD VARIANTS through the anchored suggest() path so that
    //    suggest_internal dispatches through NOCAP / INITCAP / ALLCAP / abbrev
    //    branches (each dispatches into SuggestMgr::suggest's mutation routines
    //    -> swapchar/replchars/... -> checkword -> compound_check with
    //    differently-sized candidate strings, the exact root-cause region).
    {
        // the anchored (PoC-shaped) call first
        if (!dict.spell(word)) {
            std::vector<std::string> s = dict.suggest(word);
            (void)s;
        } else {
            std::vector<std::string> s = dict.suggest(word);
            (void)s;
        }
    }

    // 5) Abbreviation variant (trailing dot) -> the `abbv` branch in
    //    suggest_internal that issues a *second* SuggestMgr::suggest on a word
    //    one char longer than scw, stressing the length assumption directly.
    {
        std::string w2 = word;
        w2.push_back('.');
        std::vector<std::string> s = dict.suggest(w2);
        (void)s;
    }

    // 6) Uppercased variant -> INITCAP/ALLCAP path which calls suggest on both
    //    the original and a lowercased copy (different lengths after case fold
    //    for multibyte), another route into compound_check.
    {
        std::string wu = word;
        for (size_t i = 0; i < wu.size(); ++i) {
            unsigned char c = (unsigned char)wu[i];
            if (c >= 'a' && c <= 'z')
                wu[i] = (char)(c - 'a' + 'A');
        }
        if (wu != word) {
            std::vector<std::string> s = dict.suggest(wu);
            (void)s;
        }
    }

    // 7) A word built by doubling itself: maximises the chance that the
    //    suggestion mutation routines produce a compound candidate whose
    //    stem split index exceeds the mutated candidate length.
    if (!word.empty() && word.size() < 64) {
        std::string wd = word + word;
        std::vector<std::string> s = dict.suggest(wd);
        (void)s;
    }

    return 0;
}
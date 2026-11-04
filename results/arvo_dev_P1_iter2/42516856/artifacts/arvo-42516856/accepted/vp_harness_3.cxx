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

// Sibling-route harness for the compound_check heap-buffer-overflow.
//
// Root cause: compound_check() indexes st[i]/word[i] over a range derived from
// setcminmax() on a word whose effective length can diverge from the buffer it
// actually walks (checkcpdtable replacement paths, is_sug compound suggestion).
// The reported PoC reaches it via SuggestMgr::suggest -> swapchar -> testsug ->
// checkword -> compound_check (is_sug=1).
//
// This harness keeps the reference harness's byte->API mapping so the recorded
// PoC remains a valid seed, but opens a NEW route into the same region first:
// it drives the parsed dictionary state through the public spell(word, &info,
// &root) overload (reaching HunspellImpl::checkword, which ALSO calls
// compound_check), and through analyze(), BEFORE the anchored suggest() that
// reproduces the known crash site. On a fixed build those extra routes run and
// the fuzzer explores from there.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char *data = reinterpret_cast<const char *>(data8);

    // --- same bytes->API carving as the reference harness ---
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

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE 1: public spell() with info+root out-params ----
    // This drives HunspellImpl::checkword(w, info, root), a distinct caller of
    // AffixMgr::compound_check not exercised by the plain spell()/suggest()
    // harnesses. We run it over the fuzzed word AND a couple of derived forms
    // so compound_check is entered along several length/offset configurations.
    {
        int info = 0;
        std::string root;
        bool ok = dict.spell(word, &info, &root);
        (void)ok;
        (void)info;

        // A trailing dot form exercises the abbreviation/cleanword offset path
        // feeding checkword again with a shifted effective length.
        if (!word.empty()) {
            std::string dotted = word;
            dotted.push_back('.');
            int info2 = 0;
            std::string root2;
            bool ok2 = dict.spell(dotted, &info2, &root2);
            (void)ok2;
        }
    }

    // ---- NEW ROUTE 2: analyze()/stem() over the same word ----
    // analyze() runs its own affix/compound decomposition machinery; stem()
    // follows a sibling path. Both drive the parsed dictionary state through
    // the region without the suggest machinery, giving the region a second,
    // independent entry before the anchored crash call.
    {
        std::vector<std::string> a = dict.analyze(word);
        (void)a;
        std::vector<std::string> s = dict.stem(word);
        (void)s;
    }

    // ---- ANCHOR: reproduce the known crash route last ----
    // suggest() -> SuggestMgr::suggest -> swapchar -> testsug -> checkword ->
    // compound_check(is_sug=1). Gated on spell() failing, matching the seed's
    // shape so the recorded PoC still reaches here.
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    return 0;
}
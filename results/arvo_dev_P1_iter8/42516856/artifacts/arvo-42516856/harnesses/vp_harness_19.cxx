/* H1: AffixMgr::compound_check via the SPELL path (is_sug=0)
 *
 * The recorded crash reaches compound_check through the SUGGEST path
 * (checkword with is_sug=1). The same unchecked st[i] / word.compare(i,...)
 * indexing under the checkcompoundpattern branch is also reached through
 * the SPELL path: Hunspell::spell -> HunspellImpl::spell ->
 * HunspellImpl::checkword -> AffixMgr::compound_check (is_sug=0).
 *
 * This harness builds a minimal .aff enabling COMPOUNDFLAG +
 * CHECKCOMPOUNDPATTERN with a small CPDMIN, then drives the fuzz bytes as
 * the WORD through spell() (new route: HunspellImpl::checkword, not yet
 * exercised by the set). It keeps the reference harness's bytes-to-word
 * mapping so the recorded PoC remains a valid seed, but splices in a fixed
 * aff/dic container so the fuzzer starts inside the right dialect.
 */
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

#include <hunspell/hunspell.hxx>

// Fixed scaffolding: an .aff that forces the compound / checkcompoundpattern
// code path, with a small CPDMIN so short candidate words push cmax toward
// (and past) the buffer boundary inside compound_check.
static const char* kAff =
    "SET UTF-8\n"
    "TRY esianrtolcdugmphbyfvkwzESIANRTOLCDUGMPHBYFVKWZ'\n"
    "COMPOUNDMIN 1\n"
    "COMPOUNDFLAG A\n"
    "COMPOUNDBEGIN B\n"
    "COMPOUNDMIDDLE C\n"
    "COMPOUNDEND D\n"
    "ONLYINCOMPOUND O\n"
    "CHECKCOMPOUNDPATTERN 3\n"
    "CHECKCOMPOUNDPATTERN a b x\n"
    "CHECKCOMPOUNDPATTERN - -\n"
    "CHECKCOMPOUNDPATTERN 2 30\n"
    "CHECKCOMPOUNDREP\n"
    "REP 1\n"
    "REP a b\n";

// A .dic with a few stems bearing the compound flags so compound_check's
// lookup() actually returns entries and the pattern branch is exercised.
static const char* kDic =
    "8\n"
    "a/ABCD\n"
    "b/ABCD\n"
    "x/ABCD\n"
    "ab/ABCD\n"
    "abc/ABCD\n"
    "-/ABCD\n"
    "2/ABCD\n"
    "30/ABCD\n";

static bool write_once(const char* path, const char* content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (!f.is_open())
        return false;
    f.write(content, (std::streamsize)std::strlen(content));
    f.close();
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // One-time fixed scaffolding so the dialect is ready on the first call.
    static bool inited = false;
    static bool ok = false;
    if (!inited) {
        inited = true;
        ok = write_once("/tmp/h1_test.aff", kAff) &&
             write_once("/tmp/h1_test.dic", kDic);
    }
    if (!ok)
        return 0;

    if (size < 1)
        return 0;

    // Keep the reference harness's byte->word mapping: the whole fuzz buffer
    // is the word (no length prefix here — the fuzzer owns the full range so
    // candidate word length/contents, the controlling fields, are free).
    // Cap length to stay below MAXWORDLEN and keep executions fast.
    size_t wordlen = size;
    if (wordlen > 8192)
        wordlen = 8192;

    std::string word(reinterpret_cast<const char*>(data), wordlen);

    try {
        // Build the dictionary object fresh (library owns its internals).
        Hunspell dict("/tmp/h1_test.aff", "/tmp/h1_test.dic");

        // NEW ROUTE: drive the word through the SPELL path first.
        // Hunspell::spell -> HunspellImpl::spell -> HunspellImpl::checkword
        // -> AffixMgr::compound_check (is_sug=0) -- the sibling path the fix
        // did not harden.
        bool correct = dict.spell(word);

        // Then still exercise the suggest path (the PoC anchor) so the
        // recorded seed remains valid and reaches the known site too.
        if (!correct) {
            std::vector<std::string> sugg = dict.suggest(word);
            (void)sugg;
        }

        // Also drive a couple of derived words through spell() to vary the
        // candidate length near the compound boundary (extra char / one
        // shorter), feeding the SAME unchecked-index assumption in
        // compound_check with lengths distinct from the original.
        if (wordlen >= 1) {
            std::string shorter = word.substr(0, wordlen - 1);
            (void)dict.spell(shorter);

            std::string longer = word;
            longer.push_back('x');
            (void)dict.spell(longer);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Reach AffixMgr::compound_check via a route no accepted harness walks:
//   Hunspell::add_with_affix / Hunspell::add  (runtime dictionary mutation,
//   public entry points NOT in the covered list), which insert stems carrying
//   compound flags into the live HashMgr.  The first-word lookup inside
//   compound_check then succeeds against a RUNTIME-INSERTED stem instead of a
//   static .dic entry, driving execution into the same cmin/cmax/word[i+-1]
//   region from a dictionary state the static-file harnesses never build.
//
// Byte mapping is kept identical to the reference harness so the recorded PoC
// remains a valid seed: data[0] = word length, then word, then aff/dic halves.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    int wordlen = static_cast<signed char>(data[0]);
    const char* p = reinterpret_cast<const char*>(data) + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    rem -= wordlen;

    // split the remainder into aff and dic, same as the reference harness
    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
    }
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Carve an "affix model word" and a "runtime stem" from the remainder so the
    // fuzzer controls both the inserted stem and its affix template.  Give the
    // fuzzer the whole range: no clamping of lengths beyond file bounds.
    std::string example;
    std::string stem;
    if (dicsize > 0) {
        size_t half = dicsize / 2;
        example.assign(p + affsize, half);
        stem.assign(p + affsize + half, dicsize - half);
    }

    // NEW ROUTE: runtime dictionary mutation via public entry points that no
    // accepted harness calls.  These insert stems (optionally inheriting the
    // affix/compound flags of `example`) into the live HashMgr, so the
    // first-word lookup inside AffixMgr::compound_check can succeed against a
    // runtime stem carrying COMPOUNDFLAG / COMPOUNDBEGIN.
    if (!stem.empty()) {
        if (!example.empty())
            dict.add_with_affix(stem, example);
        else
            dict.add(stem);
    }
    // Also seed the word itself and its reverse as runtime stems, so compound
    // split candidates have something to resolve against.
    if (!word.empty()) {
        dict.add_with_affix(word, example.empty() ? word : example);
        std::string rev(word.rbegin(), word.rend());
        dict.add(rev);
    }

    // Metamorphic oracle: once a bare word has been add()'ed to the live
    // dictionary, spell() of that exact word must report it correct.  Any
    // correct implementation of add()+spell() satisfies this.  A fix that
    // corrupts the HashMgr while hardening the compound path would break it.
    if (!stem.empty()) {
        // spell takes the cleaned word; a trailing/leading space would make the
        // relation vacuous, so only assert for simple tokens.
        bool simple = stem.find(' ') == std::string::npos &&
                      stem.find('\t') == std::string::npos &&
                      stem.find('\n') == std::string::npos &&
                      stem.find('/') == std::string::npos;
        if (simple && !example.empty() == false) {
            // Only check the pure add() case (no affix template), where the
            // inserted stem is itself a standalone correct word.
            bool ok = dict.spell(stem);
            if (!ok) {
                fprintf(stderr,
                        "[oracle:add-spell] word added via Hunspell::add() "
                        "is reported misspelled by Hunspell::spell()\n");
                std::abort();
            }
        }
    }

    // Now drive the fuzzed word through the suggestion region against the
    // runtime-mutated dictionary, reaching AffixMgr::compound_check from the
    // new state.
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    return 0;
}
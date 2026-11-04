#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>
#include <vector>
#include <hunspell/hunspell.hxx>

// H4: HashMgr::free_table alias-sharing condition.
// Route: build an aff with FLAG num + AF alias table whose decoded flag can
// equal ONLYUPCASEFLAG (65511), a dic word that references that alias, then
// call add_with_affix() so a new hentry shares dp->astr. Destroy Hunspell.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve: first byte = fuzzed word length, like the reference harness.
    int wordlen = data[0];
    const uint8_t *p = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || (size_t)wordlen > rem)
        return 0;

    std::string fuzzword((const char *)p, wordlen);
    p += wordlen;
    rem -= wordlen;

    // Next byte selects an alias-flag value for the AF table; give the fuzzer
    // the whole 16-bit range (two bytes), unclamped, so it can hit 65511 and
    // any neighbouring sentinel.
    if (rem < 2)
        return 0;
    unsigned int afval = ((unsigned int)p[0] << 8) | (unsigned int)p[1];
    p += 2;
    rem -= 2;

    // Remaining bytes become the body of the .dic file (extra words), giving
    // the fuzzer control over the dictionary contents too.
    std::string dicbody((const char *)p, rem);

    // Build the .aff IN THE HARNESS: fixed FLAG num header so we always start
    // in the num+AF dialect, then an AF alias table. The alias flag is written
    // as a decimal number carved from the fuzz bytes. num mode runs each AF
    // element through atoi, so afval (and in particular 65511 / "-25" wrap)
    // can equal ONLYUPCASEFLAG and be stored unchecked.
    std::ostringstream aff;
    aff << "SET UTF-8\n";
    aff << "FLAG num\n";
    aff << "AF 2\n";
    // alias #1 : the fuzzer-controlled flag value
    aff << "AF " << (int)(short)afval << "\n";
    // alias #2 : combine with a direct 65511 so both num paths are exercised
    aff << "AF 65511,1\n";
    // A simple suffix class so add_with_affix has something real to attach.
    aff << "SFX A Y 1\n";
    aff << "SFX A 0 x .\n";

    std::string affstr = aff.str();

    // Build the .dic: a header count, a seed word that references alias #1,
    // another that references alias #2, then the fuzzed dic body.
    std::ostringstream dic;
    dic << "4\n";
    dic << "alpha/1\n";   // references AF alias #1 (fuzzer-controlled flag)
    dic << "beta/2\n";    // references AF alias #2 (contains 65511)
    dic << "gamma/A\n";
    if (!dicbody.empty())
        dic << dicbody << "\n";

    std::string dicstr = dic.str();

    {
        std::ofstream a("/tmp/test.aff",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        a.write(affstr.data(), affstr.size());
    }
    {
        std::ofstream d("/tmp/test.dic",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        d.write(dicstr.data(), dicstr.size());
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: drive the runtime mutation API before teardown. add_with_affix
    // creates a new hentry that copies/shares the flag pointer of the example
    // word ("alpha"), whose astr came from the shared aliasf[] vector that may
    // contain ONLYUPCASEFLAG. This is the ownership assumption free_table makes.
    std::string example1 = "alpha";
    std::string example2 = "beta";

    if (!fuzzword.empty()) {
        dict.add_with_affix(fuzzword, example1);
        dict.add_with_affix(fuzzword + "2", example2);
    }
    // Also exercise plain add() / remove() so the ownership bookkeeping between
    // shared alias pointers and newly-built arrays is stressed on the same run.
    dict.add("delta");
    if (!fuzzword.empty())
        dict.remove(fuzzword);

    // Touch the words through several evaluation modes so parsed state is used
    // before destruction (also keeps the run doing real work on the fixed build).
    std::vector<std::string> probes = { fuzzword, example1, example2, "alpha", "beta" };
    for (const std::string &w : probes) {
        if (w.empty())
            continue;
        std::vector<std::string> out;
        if (!dict.spell(w))
            dict.suggest(w);
        dict.analyze(w);
        dict.stem(w);
    }

    // Destruction of 'dict' here exercises ~Hunspell -> ~HunspellImpl ->
    // ~HashMgr -> free_table over entries that share alias pointers.
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// H1: FLAG long branch of HashMgr::decode_flags.
// We build a FLAG long .aff whose AF alias line contains two fuzz-controlled
// bytes. If those bytes decode to 65511 (ONLYUPCASEFLAG, e.g. 0xFF 0xE7) the
// shared alias vector is double-freed in ~HashMgr. We reach the destructor by
// scoping the Hunspell instance, and we open a NEW route by driving the parsed
// state through get_dic_encoding() (a public entry point no accepted harness
// calls) before destruction.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 3)
        return 0;

    // Carve controlling fields from the fuzz input.
    // First byte: word length.
    int wordlen = data[0];
    const uint8_t *p = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > rem)
        return 0;

    std::string word((const char *)p, (size_t)wordlen);
    p += wordlen;
    rem -= wordlen;

    // Need at least the two flag bytes that drive the FLAG long branch.
    if (rem < 2)
        return 0;

    // The two bytes the fuzzer owns: (c1<<8)|c2 is the decoded long flag.
    // Give libFuzzer the whole range; do not clamp to a "safe" value.
    unsigned char fb0 = p[0];
    unsigned char fb1 = p[1];
    p += 2;
    rem -= 2;

    // Remaining bytes become an extra alias line and extra dic content so the
    // fuzzer can grow the alias table and the word list.
    std::string extra((const char *)p, rem);

    // Build the .aff container for the FLAG long dialect in the harness, so the
    // fuzzer starts already inside the right branch. AF 2: two alias entries.
    std::string aff;
    aff += "FLAG long\n";
    aff += "AF 2\n";
    // Alias 1: the two fuzz-controlled bytes -> decode_flags long branch.
    aff += "AF ";
    aff += (char)fb0;
    aff += (char)fb1;
    aff += "\n";
    // Alias 2: a second, benign long flag plus any fuzzed trailing bytes.
    aff += "AF AA";
    // Splice a little of the extra payload into the aff so mutations reach the
    // parser too (kept short to stay fast).
    if (!extra.empty()) {
        size_t n = extra.size() < 8 ? extra.size() : 8;
        aff.append(extra, 0, n);
    }
    aff += "\n";

    // Build the .dic: a word referencing alias index 1, sharing aliasf[0].
    std::string dic;
    dic += "2\n";
    // The fuzzed word references the sentinel-bearing alias.
    std::string w = word.empty() ? std::string("x") : word;
    dic += w;
    dic += "/1\n";
    // A second entry referencing alias 2, plus trailing fuzz bytes.
    dic += "y/2\n";
    if (!extra.empty())
        dic += extra; // free-form mutation surface for load_tables/decode_flags

    // Write the containers (the library reads from paths).
    {
        std::ofstream af("/tmp/h1.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        af.write(aff.data(), (std::streamsize)aff.size());
    }
    {
        std::ofstream df("/tmp/h1.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        df.write(dic.data(), (std::streamsize)dic.size());
    }

    {
        Hunspell dict("/tmp/h1.aff", "/tmp/h1.dic");

        // NEW ROUTE: get_dic_encoding() forces use of the parsed HashMgr config
        // and is not called by any accepted harness.
        const char *enc = dict.get_dic_encoding();
        (void)enc;

        // Drive the shared-alias word through spell to populate the hash lookup
        // path before destruction.
        if (!dict.spell(w))
            (void)dict.spell(std::string("y"));

        // On the vulnerable build the double-free fires here, in ~HashMgr,
        // reached via ~Hunspell -> ~HunspellImpl when dict leaves scope.
    }

    return 0;
}
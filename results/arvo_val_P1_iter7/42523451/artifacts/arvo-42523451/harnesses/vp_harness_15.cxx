#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// H1: HashMgr::decode_flags FLAG long branch.
// Build an .aff that forces "FLAG long", splice two fuzz-controlled bytes into
// an AF alias line so (c1<<8)|c2 can equal ONLYUPCASEFLAG (65511 = 0xFFE7),
// then a .dic word references that alias ("/1"). Destruction of Hunspell runs
// ~HashMgr -> free_table over the FLAG long path.
//
// New route vs. existing harnesses:
//  - forces FLAG long (sibling branch of decode_flags, not FLAG num)
//  - exercises runtime add()/remove() of alias-referencing words before teardown
//  - metamorphic oracle: a word added at runtime must then spell() as correct.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), static_cast<std::streamsize>(s.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    // Reference-harness mapping: first byte = word length, then word bytes.
    int wordlen = static_cast<int>(data[0]);
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), static_cast<size_t>(wordlen));
    p += wordlen;
    rem -= wordlen;

    // The two flag bytes that the fuzzer owns for the FLAG long branch.
    // Default to 0xFF 0xE7 (==65511==ONLYUPCASEFLAG) so the PoC route is live,
    // but let mutation vary them freely across the whole range.
    unsigned char fb0 = 0xFF, fb1 = 0xE7;
    if (rem >= 1) fb0 = p[0];
    if (rem >= 2) fb1 = p[1];
    if (rem >= 2) { p += 2; rem -= 2; }
    else if (rem >= 1) { p += 1; rem -= 1; }

    // Remaining bytes become extra AF alias payload / extra dic words.
    std::string extra(reinterpret_cast<const char*>(p), rem);

    // Build the .aff in FLAG long mode with an AF alias table.
    // In FLAG long mode each flag is two raw bytes; emit fb0,fb1 directly.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "FLAG long\n";
    aff += "AF 2\n";
    aff += "AF ";
    aff.push_back(static_cast<char>(fb0));
    aff.push_back(static_cast<char>(fb1));
    aff += "\n";
    aff += "AF ";
    // second alias uses the fuzz-owned extra bytes (bounded) if any, else a flag
    if (!extra.empty()) {
        size_t take = extra.size() < 4 ? extra.size() : 4;
        aff.append(extra.data(), take);
    } else {
        aff += "AA";
    }
    aff += "\n";

    // Build the .dic: words reference alias index 1 (the sentinel-bearing one).
    std::string dic;
    dic += "2\n";
    if (word.empty())
        dic += "x/1\n";
    else {
        dic += word;
        dic += "/1\n";
    }
    dic += "y/2\n";

    write_file("/tmp/h1_long.aff", aff);
    write_file("/tmp/h1_long.dic", dic);

    {
        Hunspell dict("/tmp/h1_long.aff", "/tmp/h1_long.dic");

        // Drive the parsed FLAG long state deeper before teardown.
        std::string w = word.empty() ? std::string("x") : word;

        // Query spell/suggest/analyze/stem to exercise the alias-backed hentry.
        bool before = dict.spell(w);
        if (!before) {
            dict.suggest(w);
            dict.analyze(w);
            dict.stem(w);
        }

        // Runtime route: add a new word carrying the alias-affected flags, then
        // metamorphic oracle: after add(), the word must spell as correct.
        std::string runtime = "metamorphZ";
        if (dict.add(runtime) == 0) {
            if (!dict.spell(runtime)) {
                fprintf(stderr,
                        "[oracle:add-then-spell] word added via add() did not "
                        "spell as correct on FLAG long build\n");
                std::abort();
            }
            // remove() path exercises astr replacement under aliasf presence.
            dict.remove(runtime);
        }

        // add_with_affix sharing alias index 1's vector (the sentinel one).
        dict.add_with_affix(std::string("affixed"), w);

        // dict goes out of scope here -> ~Hunspell -> ~HunspellImpl -> ~HashMgr
        // -> free_table() over the FLAG long alias table.
    }

    return 0;
}
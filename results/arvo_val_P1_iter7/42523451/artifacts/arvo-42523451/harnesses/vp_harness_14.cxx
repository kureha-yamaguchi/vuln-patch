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
// The long-flag branch builds each flag as (c1<<8)|c2. Bytes "\xff\xe7"
// yield 65511 == ONLYUPCASEFLAG with no sign trick, so an AF alias vector
// shared by a dic word ("x/1") is deleted by free_table() (TESTAFF sentinel)
// and again by the ~HashMgr aliasf loop -> double free.
//
// New route vs the accepted set: we drive the fuzzed input through
// spellml() and get_dic_encoding() (public entry points no accepted
// harness calls) BEFORE the destructor anchor, so on the fixed build the
// whole harness runs and the fuzzer explores those paths; and we build a
// FLAG long container in-harness so the fuzzer starts in the right dialect.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), static_cast<std::streamsize>(s.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same leading-length-byte word mapping as the reference harness so the
    // recorded PoC remains a valid seed.
    if (size < 1)
        return 0;

    const uint8_t* p = data;
    size_t n = size;

    int wordlen = static_cast<signed char>(p[0]);
    ++p; --n;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > n)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), static_cast<size_t>(wordlen));
    p += wordlen;
    n -= wordlen;

    // Carve the two FLAG long bytes that the fuzzer OWNS. Seed them with the
    // sentinel-producing pair FF E7 so the anchor is reachable from day one,
    // but let libFuzzer mutate the full range (do not clamp).
    unsigned char fb0 = 0xff, fb1 = 0xe7;
    if (n >= 1) { fb0 = p[0]; ++p; --n; }
    if (n >= 1) { fb1 = p[0]; ++p; --n; }

    // Remaining bytes become an extra AF alias and extra dic words, giving the
    // fuzzer control over the alias table / word list while we fix the dialect
    // header. We splice the owned flag bytes into the AF field that matters.
    std::string extra(reinterpret_cast<const char*>(p), n);

    // Build the FLAG long .aff container in-harness.
    std::string aff;
    aff += "FLAG long\n";
    aff += "AF 2\n";
    aff += "AF ";
    aff.push_back(static_cast<char>(fb0));
    aff.push_back(static_cast<char>(fb1));
    aff += "\n";
    aff += "AF AB\n";
    if (!extra.empty()) {
        // let fuzzer influence the aff tail (more AF lines, options, etc.)
        aff += extra;
        aff += "\n";
    }

    // Build a .dic whose word references alias index 1 (the sentinel-bearing
    // vector), sharing the aliasf[0] pointer -> double free in free_table +
    // ~HashMgr aliasf loop.
    std::string dic;
    dic += "2\n";
    dic += "word/1\n";
    dic += "lorem/1\n";

    write_file("/tmp/h1_test.aff", aff);
    write_file("/tmp/h1_test.dic", dic);

    {
        Hunspell dict("/tmp/h1_test.aff", "/tmp/h1_test.dic");

        // NEW ROUTE: drive the parsed state through public entry points the
        // accepted set does not call, before the destructor anchor.
        char* enc = dict.get_dic_encoding();
        (void)enc;

        // spellml: XML-driven spell/suggest entry point not used by the set.
        {
            std::string q =
                "<?xml?><query type=\"analyze\"><word>" + word + "</word></query>";
            std::string res = dict.spellml(q);
            (void)res;
        }

        // Also exercise the ordinary evaluation modes so the alias-shared
        // hentry is touched along multiple code paths.
        if (!dict.spell(word)) {
            std::vector<std::string> sug = dict.suggest(word);
            (void)sug;
        }
        std::vector<std::string> an = dict.analyze(word);
        (void)an;

        // Metamorphic oracle: spell() must be deterministic. Any correct
        // implementation returns the same verdict for the same word on the
        // same (immutable) dictionary. A fix that corrupts the hash table
        // without crashing could violate this.
        bool a = dict.spell(word);
        bool b = dict.spell(word);
        if (a != b) {
            fprintf(stderr, "[oracle:spell-determinism] spell() disagreed on repeated query\n");
            std::abort();
        }

        // Anchor: when dict goes out of scope here, ~Hunspell -> ~HunspellImpl
        // -> ~HashMgr -> free_table() + aliasf loop runs over the shared
        // sentinel-bearing alias vector.
    }

    return 0;
}
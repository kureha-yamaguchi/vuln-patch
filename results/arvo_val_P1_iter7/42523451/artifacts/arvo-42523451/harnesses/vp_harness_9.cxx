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

// H8: HashMgr::load_tables -- dic flags reference a sentinel (65511)
// via 'FLAG num' with NO AF alias table. The decoded flag vector for the
// dic entry is single-owned, but free_table()'s ownership test keys on
// ONLYUPCASEFLAG (65511) and may delete it, then ~HashMgr frees it again.
//
// Route divergence from the reference harness:
//   - We FIX the aff container to 'FLAG num' (the dialect that lets a
//     user flag wrap/equal the internal sentinel), and build the dic
//     scaffold '1\nword/<fuzz>\n' with NO AF lines, so load_tables()
//     decodes the raw dic flags directly (the H8 site).
//   - The fuzzer owns the flag text after the slash.
//   - Before the destructor path, we drive the parsed state through
//     stem()/analyze()/generate() -- public entry points the accepted
//     harnesses in this set do not run on this route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Reference mapping: first byte = word length, then word bytes.
    int wordlen = static_cast<unsigned char>(data[0]);
    const uint8_t *p = data + 1;
    size_t rem = size - 1;
    if ((size_t)wordlen > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // The remaining bytes are the fuzzer-controlled FLAG text spliced into
    // the dic entry after '/'. Give libFuzzer the whole range here: this is
    // the controlling field (num value / comma-list) at the H8 site.
    std::string flagtext(reinterpret_cast<const char*>(p), rem);

    // --- Build the aff container: FLAG num, NO AF table (H8 scaffold). ---
    std::string aff;
    aff += "FLAG num\n";
    // A couple of trivial affix classes so continuation flags are parseable
    // and stem/analyze/generate have something to chew on.
    aff += "TRY esiatnrolcdugmphbyfvkwzESIATNROLCDUGMPHBYFVKWZ\n";

    // --- Build the dic: 1 entry 'word/<fuzz>' (no AF alias referenced). ---
    // load_tables() calls decode_flags() on the raw '<fuzz>' flag string.
    std::string dic;
    dic += "1\n";
    if (word.empty())
        word = "word";
    dic += word;
    dic += "/";
    dic += flagtext;
    dic += "\n";

    // Write temp files (the public ctor wants file paths).
    {
        std::ofstream afff("/tmp/h8.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), (std::streamsize)aff.size());
    }
    {
        std::ofstream dicf("/tmp/h8.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), (std::streamsize)dic.size());
    }

    // Construct -> this runs load_tables() -> decode_flags() on the dic flag.
    Hunspell dict("/tmp/h8.aff", "/tmp/h8.dic");

    // Drive the same parsed state deeper through public entry points this
    // set's accepted harnesses do not exercise on the H8 (no-AF) route.
    // These exercise the stored (possibly sentinel-bearing) flag vector
    // before the destructor path.
    if (!dict.spell(word)) {
        dict.suggest(word);
    }

    {
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;
    }
    {
        std::vector<std::string> analysis = dict.analyze(word);
        (void)analysis;
        std::vector<std::string> gens = dict.generate(word, word);
        (void)gens;
    }

    // Also spell a capitalized variant: this can trigger the
    // onlyupcase/captype flag-vector construction paths that interact with
    // the sentinel ownership test in free_table().
    if (!word.empty()) {
        std::string cap = word;
        if (cap[0] >= 'a' && cap[0] <= 'z')
            cap[0] = (char)(cap[0] - 'a' + 'A');
        if (!dict.spell(cap))
            dict.suggest(cap);
    }

    // Destructor here runs ~Hunspell -> ~HunspellImpl -> ~HashMgr ->
    // free_table(), the region named in the crash report.
    return 0;
}
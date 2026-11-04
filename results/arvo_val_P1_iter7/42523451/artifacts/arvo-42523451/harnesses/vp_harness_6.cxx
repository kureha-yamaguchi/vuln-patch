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

// H5: drive add_hidden_capitalized_word / add_word via capitalized dic words
// that reference an AF alias carrying the ONLYUPCASEFLAG sentinel (65511),
// so free_table()'s ownership test misattributes the shared alias vector and
// ~HashMgr double-frees. Route differs from the accepted set by exercising
// generate() (sibling public entry point) and feeding capitalized words.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve a word from the leading bytes (same mapping discipline as the
    // reference harness: first byte = length, then that many bytes).
    size_t wordlen = data[0];
    const uint8_t *p = data + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // The remainder is the fuzzer-controlled flag/alias payload. We splice it
    // into the AF alias line(s) so libFuzzer owns the decoded flag value and
    // can explore num/long/UTF-8 flag dialects and comma lists freely.
    std::string payload(reinterpret_cast<const char*>(p), rem);

    // Build the .aff container in-harness. Fixed header forces FLAG num and an
    // AF alias table; the fuzzer controls the actual alias flag bytes, so a
    // value equal to ONLYUPCASEFLAG (num "-25" / "65511") can be reached. We
    // also declare FORBIDDENWORD so hidden-capitalized copies gain flag vectors
    // containing the internal sentinel.
    std::string aff;
    aff  = "FLAG num\n";
    aff += "FORBIDDENWORD 65510\n";
    aff += "ONLYINCOMPOUND 65509\n";
    aff += "AF 3\n";
    // First alias line is entirely fuzzer-controlled.
    aff += "AF ";
    aff += payload;
    aff += "\n";
    // Second alias: direct sentinel candidate (positive form).
    aff += "AF 65511\n";
    // Third alias: comma list whose later element is the sentinel.
    aff += "AF 1,65511\n";
    // A simple suffix rule referencing an alias as continuation class.
    aff += "SFX A Y 1\n";
    aff += "SFX A 0 s .\n";

    // Build the .dic: capitalized / mixed-case words that reference the alias
    // indices. Capitalized words drive add_hidden_capitalized_word / add_word,
    // which construct flag vectors carrying ONLYUPCASEFLAG.
    std::string dic;
    dic  = "6\n";
    dic += "Abc/1\n";          // capitalized -> hidden-capitalized copy
    dic += "ABC/2\n";          // all-upper
    dic += "AbCdE/3\n";        // mixed
    // Include the fuzzed word with an alias reference if it is a plausible word.
    if (!word.empty() && word.find('\n') == std::string::npos) {
        dic += word;
        dic += "/1\n";
    } else {
        dic += "Xyz/1\n";
    }
    dic += "aaa/2\n";
    dic += "Bbb/3\n";

    std::ofstream afff("/tmp/h5.aff",
        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    afff.write(aff.data(), aff.size());
    afff.close();

    std::ofstream dicf("/tmp/h5.dic",
        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dicf.write(dic.data(), dic.size());
    dicf.close();

    {
        // Construct the checker. Parsing AF (parse_aliasf -> decode_flags) and
        // load_tables (add_word / add_hidden_capitalized_word) run here.
        Hunspell dict("/tmp/h5.aff", "/tmp/h5.dic");

        // Drive the shared-alias state through several public entry points
        // BEFORE destruction, so on a fixed build the harness keeps exploring.
        if (!dict.spell(word))
            dict.suggest(word);

        // Capitalized probes exercise add_hidden_capitalized_word lookups.
        dict.spell("Abc");
        dict.spell("ABC");
        dict.spell("AbCdE");

        // generate(): sibling public entry point not used by the accepted set.
        // It morphs words using the (possibly sentinel-bearing) alias/affix
        // flag vectors, pushing the shared pointers through another path.
        {
            std::vector<std::string> gen = dict.generate("Abc", "ABC");
            (void)gen;
            std::vector<std::string> gen2 = dict.generate(word, "Abc");
            (void)gen2;
        }

        // add_with_affix: install a runtime word sharing an alias example's
        // flag vector, another way a sentinel-bearing pointer enters a hentry.
        dict.add_with_affix("Zzz", "Abc");
        dict.add_with_affix(word.empty() ? std::string("Qq") : word, "ABC");

        // Analyze/stem traverse the flag vectors of the capitalized entries.
        dict.analyze("Abc");
        dict.stem("ABC");

        // Destructor runs here: ~Hunspell -> ~HunspellImpl -> ~HashMgr ->
        // free_table(), the anchored region.
    }

    return 0;
}
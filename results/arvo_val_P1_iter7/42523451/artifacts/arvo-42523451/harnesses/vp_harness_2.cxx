/* H3: FLAG num, positive 65511 or comma-list values sharing an alias vector.
 *
 * Root cause: HashMgr::decode_flags() accepts a user-supplied flag equal to the
 * internal sentinel ONLYUPCASEFLAG (65511). In FLAG num mode this can be written
 * directly ("65511"), via a negative that wraps ("-25"), or as a later element of
 * a comma list ("1,65511"). parse_aliasf() stores it unchecked. A dic word that
 * references that alias index then shares a pointer that free_table() frees
 * (because TESTAFF fires on the sentinel) and ~HashMgr frees again -> double free.
 *
 * Route divergence from the reference harness: we build the aff/dic container
 * ourselves to pin FLAG num mode and the AF alias table, splice fuzz bytes into
 * the numeric flag list, and drive the parsed state through a chain of public
 * entry points the accepted harnesses do not call (stem, analyze, add_dic,
 * add_with_affix, add, remove) before the destructor reproduces the crash.
 */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    // PoC-style layout: first byte = word length, then word bytes, then payload.
    int wordlen = static_cast<unsigned char>(data[0]);
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), static_cast<size_t>(wordlen));
    p += wordlen;
    rem -= wordlen;

    // The remaining bytes are the fuzzer-owned numeric flag list that gets spliced
    // into the AF alias line. Give libFuzzer the whole range: no clamping to
    // "safe" values, so 65511 / -25 / comma lists can all appear.
    std::string fuzz_flags(reinterpret_cast<const char*>(p), rem);

    // Sanitize only the structural newlines out of the flag field so it stays on
    // one AF line; keep digits, commas, minus, spaces, high bytes etc. unchanged.
    std::string flagfield;
    flagfield.reserve(fuzz_flags.size());
    for (char c : fuzz_flags) {
        if (c == '\n' || c == '\r')
            continue;
        flagfield.push_back(c);
    }
    if (flagfield.empty())
        flagfield = "65511"; // ensure the branch is still exercised on empty tail

    // Build the .aff container: FLAG num mode + a two-entry AF alias table.
    // Alias index 1 is the fuzzer-controlled numeric flag list; alias index 2 is a
    // benign flag. The fuzzer drives whether index 1 decodes to the sentinel.
    std::ostringstream aff;
    aff << "SET UTF-8\n";
    aff << "FLAG num\n";
    aff << "AF 2\n";
    aff << "AF " << flagfield << "\n";
    aff << "AF 1000\n";

    // Build the .dic container: words referencing the alias indices by number.
    std::ostringstream dic;
    dic << "3\n";
    dic << "hello/1\n";   // references the fuzzed alias -> shared pointer
    dic << "World/1\n";   // capitalized variant to exercise add_hidden_capitalized_word
    dic << "plain/2\n";

    write_file("/tmp/test.aff", aff.str());
    write_file("/tmp/test.dic", dic.str());

    // Construct Hunspell -> parse_aliasf -> decode_flags (FLAG num) -> load_tables.
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the parsed state through public entry points the accepted harnesses do
    // not call, so on the fixed build the fuzzer explores new routes before the
    // destructor runs.
    if (!word.empty()) {
        if (!dict.spell(word))
            dict.suggest(word);

        std::vector<std::string> st = dict.stem(word);
        std::vector<std::string> an = dict.analyze(word);
        (void)st;
        (void)an;
    }

    // Runtime mutation paths: these create/replace hentry flag vectors that may
    // share the sentinel-bearing alias pointer (H4/H5/H6 territory), still ending
    // in ~HashMgr. Index 1 is the fuzzed alias.
    dict.add_with_affix(std::string("runtimeword"), std::string("hello"));
    dict.add(std::string("addedword"));
    dict.remove(std::string("plain"));

    // Second HashMgr over the same aff (H7): add_dic builds another HashMgr that
    // re-parses AF and is destroyed in the ~HunspellImpl loop.
    dict.add_dic("/tmp/test.dic");

    // ~Hunspell -> ~HunspellImpl -> ~HashMgr -> free_table runs here, reproducing
    // the double-free on the vulnerable build along the FLAG num positive/comma route.
    return 0;
}
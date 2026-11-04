#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>
#include <hunspell/hunspell.hxx>

// H6: HashMgr::add_word() stores astr = aliasf[idx] into every hentry that
// references alias index idx. If many dic words share the same index, one
// aliasf[] buffer becomes owned by multiple hentries; free_table() then
// deletes it once per entry while ~HashMgr deletes it again via aliasf[].
//
// Container (FLAG num + AF table) is emitted here; the fuzzer owns:
//   - number of AF alias rows
//   - the single shared alias index that all dic words reference
//   - number of dic words that reference it
//   - the flag value stored in each alias row
//
// New route: we additionally load a SECOND dictionary via add_dic() so the
// insertion-side ownership assumption is exercised across a second HashMgr
// (a public entry point not used by the anchor path) before destruction.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), (std::streamsize)s.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 5)
        return 0;

    // --- carve controlling fields (full range, unclamped semantics) ---
    unsigned af_rows   = data[0];                 // declared AF alias count
    unsigned shared_ix = data[1];                 // the alias index all words use
    unsigned num_words = data[2];                 // dic words sharing that index
    unsigned flagval   = (unsigned)data[3] | ((unsigned)data[4] << 8); // flag in alias row

    const uint8_t* payload = data + 5;
    size_t paylen = size - 5;

    // keep per-input work small
    if (af_rows   > 64)  af_rows   = (af_rows   % 64) + 1;
    if (num_words > 64)  num_words = (num_words % 64) + 1;
    if (af_rows   == 0)  af_rows   = 1;
    if (num_words == 0)  num_words = 1;

    // --- build AFF: FLAG num + AF alias table ---
    std::ostringstream aff;
    aff << "FLAG num\n";
    aff << "AF " << af_rows << "\n";
    for (unsigned i = 0; i < af_rows; ++i) {
        // each alias row decodes to a flag vector; use fuzzed flag value so
        // decode_flags / add_word see varied (possibly overlapping/out-of-range)
        // flag numbers, including ones near ONLYUPCASEFLAG (65511).
        unsigned v = (flagval + i * 7u) % 65536u;
        aff << "AF " << v << "\n";
    }

    // Splice remaining fuzz bytes as extra aff directives so mutations can
    // reshape the dialect (COMPOUNDFLAG, FORBIDDENWORD, etc.) without us
    // guessing. Only use printable-ish/newline-safe bytes to stay inside
    // the aff parser's line model.
    {
        std::string extra;
        size_t take = paylen < 48 ? paylen : 48;
        for (size_t i = 0; i < take; ++i) {
            char c = (char)payload[i];
            if (c == '\0') c = ' ';
            extra.push_back(c);
        }
        extra.push_back('\n');
        aff << extra;
    }

    // --- build DIC: many words all referencing the SAME alias index ---
    // This is the H6 sink: add_word stores aliasf[shared_ix] into each hentry.
    std::ostringstream dic;
    dic << num_words << "\n";
    unsigned idx = (shared_ix % af_rows) + 1; // 1-based alias reference
    for (unsigned w = 0; w < num_words; ++w) {
        // distinct word surface, identical alias index -> shared astr buffer
        dic << "word" << w << "/" << idx << "\n";
    }

    std::string affstr = aff.str();
    std::string dicstr = dic.str();

    write_file("/tmp/h6.aff", affstr);
    write_file("/tmp/h6.dic", dicstr);

    // --- primary route: construct Hunspell -> parse_aliasf -> add_word(shared) ---
    Hunspell dict("/tmp/h6.aff", "/tmp/h6.dic");

    // Exercise a NEW public entry point not used by the anchor path: load a
    // second dictionary with the same shared-alias state so the insertion-side
    // assumption is tested through add_dic()'s separate HashMgr too.
    dict.add_dic("/tmp/h6.dic");

    // Drive the shared-alias entries a little before destruction so, on the
    // fixed build, the fuzzer explores lookups that touch the shared astr.
    {
        std::string probe("word0");
        if (!dict.spell(probe))
            dict.suggest(probe);
        // also probe a word surface from the payload if present
        if (paylen > 0) {
            size_t take = paylen < 32 ? paylen : 32;
            std::string w((const char*)payload, take);
            if (!dict.spell(w))
                dict.suggest(w);
        }
    }

    // Destruction here walks every HashMgr's free_table() then ~HashMgr's
    // aliasf loop -> the shared borrowed pointer is freed via each path.
    return 0;
}
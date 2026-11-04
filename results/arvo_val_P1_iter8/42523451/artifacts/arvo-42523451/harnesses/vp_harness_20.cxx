/* H4: HashMgr::decode_flags UTF-8 branch — double-free via FLAG UTF-8 AF table */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Build a FLAG UTF-8 .aff whose AF alias lines carry the raw fuzz bytes.
// This forces decode_flags() down its UTF-8 branch when parse_aliasf()
// decodes each AF line, exercising the UTF-8 allocation/ownership path
// rather than the PoC's FLAG num branch.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Carve a small controlling field: declared AF alias count.
    // Give the fuzzer the whole byte range; do not clamp to "safe" values.
    unsigned afcount = data[0];
    const uint8_t *payload = data + 1;
    size_t paylen = size - 1;

    // Split the remaining fuzz bytes across the declared AF lines so the
    // fuzzer can shape each alias body (including invalid UTF-8 / 0xff).
    std::string aff;
    aff.reserve(paylen + 64);
    aff += "SET UTF-8\n";
    aff += "FLAG UTF-8\n";

    char hdr[32];
    std::snprintf(hdr, sizeof(hdr), "AF %u\n", afcount);
    aff += hdr;

    // Emit the declared number of AF lines, slicing the payload.
    // Deliberately allow mismatch between declared count and real content.
    unsigned lines = afcount;
    if (lines == 0) lines = 1;
    if (lines > 64) lines = 64; // keep per-input work bounded

    size_t pos = 0;
    size_t chunk = (lines > 0) ? (paylen / lines) : paylen;
    if (chunk == 0) chunk = 1;

    for (unsigned i = 0; i < lines; ++i) {
        aff += "AF ";
        size_t take = chunk;
        if (pos + take > paylen)
            take = (pos < paylen) ? (paylen - pos) : 0;
        for (size_t k = 0; k < take; ++k) {
            char c = (char)payload[pos + k];
            if (c == '\n') c = ' '; // keep it one line; preserve 0xff etc.
            aff += c;
        }
        pos += take;
        aff += '\n';
    }

    // Trailing scaffold flag-using line analogous to the PoC's "/1".
    aff += "SFX A Y 1\n";
    aff += "SFX A 0 x 1\n";

    // Minimal UTF-8 dic referencing alias index 1.
    std::string dic = "2\nabc/1\nxyz\n";

    {
        std::ofstream afff("/tmp/h4_test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), (std::streamsize)aff.size());
        afff.close();

        std::ofstream dicf("/tmp/h4_test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), (std::streamsize)dic.size());
        dicf.close();
    }

    // Construct, exercise, and destroy. Construction parses the .aff (the
    // UTF-8 decode_flags/parse_aliasf path); destruction frees the alias
    // tables (HashMgr::~HashMgr -> free_table/free_flag). Drive a real
    // lookup first so the fixed build explores past construction.
    try {
        Hunspell dict("/tmp/h4_test.aff", "/tmp/h4_test.dic");

        std::string word("abc");
        if (!dict.spell(word))
            dict.suggest(word);

        // Also touch a second path through the parsed alias state.
        std::string w2("xyz");
        dict.analyze(w2);
        dict.stem(w2);
        // destructor runs here, reaching HashMgr::~HashMgr
    } catch (...) {
        return 0;
    }

    return 0;
}
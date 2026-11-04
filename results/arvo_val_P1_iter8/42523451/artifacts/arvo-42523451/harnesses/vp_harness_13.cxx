/* H1: HashMgr::parse_aliasf — FLAG num encoding.
 * Build an .aff with a 'FLAG num' header, an 'AF N' declaration, and
 * fuzzer-controlled AF alias lines so parse_aliasf()/decode_flags() can be
 * driven into the malformed/short/duplicated-index states that leave an
 * aliasf buffer doubly owned. Destruction (HashMgr::~HashMgr) then frees it.
 *
 * New route: drive the same parsed state through add_dic() (a public entry
 * point not reached by the anchor PoC path) so a second HashMgr holds the
 * same corrupt alias container before teardown.
 */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), (std::streamsize)s.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    // Carve the controlling fields from the first bytes, give libFuzzer the
    // full range (no clamping to "safe" values).
    unsigned decl_count = data[0];      // declared AF count on 'AF N' line
    unsigned emit_lines = data[1];      // how many AF lines we actually emit
    const uint8_t* payload = data + 2;
    size_t paysize = size - 2;

    // Keep the emitted table bounded so the fuzzer stays fast, but do NOT
    // force agreement between declared and emitted counts — divergence is the
    // whole point (short / long / duplicated-index tables).
    emit_lines %= 48;

    // Build the .aff buffer in memory, in the FLAG num dialect.
    std::string aff;
    aff.reserve(paysize + 64);
    aff += "FLAG num\n";
    {
        char hdr[64];
        std::snprintf(hdr, sizeof(hdr), "AF %u\n", decl_count);
        aff += hdr;
    }

    // Slice the payload into AF alias lines. Each line's body comes straight
    // from the fuzz bytes (including 0xff, negative numbers, stray bytes),
    // so decode_flags sees arbitrary num-flag content.
    size_t pos = 0;
    for (unsigned i = 0; i < emit_lines && pos < paysize; ++i) {
        aff += "AF ";
        // take a chunk up to the next payload newline marker (0x0a) or a cap
        size_t start = pos;
        while (pos < paysize && payload[pos] != '\n' && (pos - start) < 32)
            ++pos;
        aff.append(reinterpret_cast<const char*>(payload + start), pos - start);
        aff += '\n';
        if (pos < paysize && payload[pos] == '\n')
            ++pos; // consume separator
    }

    // Minimal valid dic: one word so the dictionary itself parses.
    std::string dic = "1\nword\n";

    write_file("/tmp/h1.aff", aff);
    write_file("/tmp/h1.dic", dic);

    // Second pair for the add_dic route (new entry point not on the anchor
    // path): same corrupt aff, feeding a second HashMgr through add_dic.
    write_file("/tmp/h1b.aff", aff);
    write_file("/tmp/h1b.dic", dic);

    try {
        Hunspell dict("/tmp/h1.aff", "/tmp/h1.dic");

        // Drive real work through the parsed (possibly corrupt) alias state
        // before the anchored teardown, so the fixed build keeps exploring.
        std::string word("word");
        if (!dict.spell(word))
            dict.suggest(word);

        // New route: load the same aff into a second HashMgr via add_dic.
        // On the vulnerable build the corrupt alias container is now owned by
        // two managers; both destructors run the aliasf delete[] loop.
        dict.add_dic("/tmp/h1b.aff", "/tmp/h1b.dic");

        if (!dict.spell(word))
            dict.suggest(word);

        // destruction of `dict` at scope exit drives HashMgr::~HashMgr()
    } catch (...) {
        return 0;
    }

    return 0;
}
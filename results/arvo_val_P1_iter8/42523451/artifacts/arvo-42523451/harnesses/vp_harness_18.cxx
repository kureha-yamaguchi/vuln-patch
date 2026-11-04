#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// H3: drive FLAG long encoding of HashMgr::decode_flags via AF alias lines
// containing truncated/odd-length long flags, then force HashMgr::~HashMgr().

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), (std::streamsize)content.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve controlling fields from the fuzz bytes:
    //  - byte[0]: declared AF alias count (full range, not clamped to "safe")
    //  - byte[1]: number of AF alias lines we actually emit (may differ -> short/long table)
    // The rest is the raw payload spliced into the long-flag alias contents.
    unsigned declared_count = (unsigned)data[0];     // AF N header value
    unsigned emit_lines     = (unsigned)data[1] & 0x3F; // bound line count for speed
    const uint8_t* payload  = data + 2;
    size_t payload_size     = size - 2;

    // Build the .aff for the FLAG long dialect.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "FLAG long\n";

    // AF header: declared count carved from the fuzzer (gives it the whole range).
    {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "AF %u\n", declared_count);
        aff += buf;
    }

    // Emit AF alias lines, splicing fuzz payload into long-flag content so the
    // long parser (two chars per flag) sees odd-length / truncated encodings.
    // Each line carries a slice of the payload; we deliberately allow odd lengths.
    {
        size_t off = 0;
        for (unsigned i = 0; i < emit_lines; ++i) {
            aff += "AF ";
            // slice length drawn from payload bytes (1..7), odd lengths welcome
            size_t slice = 0;
            if (off < payload_size)
                slice = (payload[off] & 0x07) + 1; // 1..8, often odd
            else
                slice = 1;
            for (size_t k = 0; k < slice; ++k) {
                uint8_t c = (off < payload_size) ? payload[off++] : (uint8_t)('a' + (i & 7));
                // keep bytes out of the newline/CR range so they stay on this AF line
                if (c == '\n' || c == '\r' || c == '\0')
                    c = (uint8_t)('x');
                aff += (char)c;
            }
            aff += '\n';
            if (off >= payload_size && i + 1 < emit_lines) {
                // wrap payload so later lines still vary with mutation
                off = 0;
            }
        }
    }

    // A rule that references alias index 1 (through long-flag alias machinery).
    aff += "SFX A Y 1\n";
    aff += "SFX A 0 s/1 .\n";

    // Minimal dictionary that uses alias index 1 as its flag set.
    std::string dic;
    dic += "2\n";
    dic += "hello/1\n";
    dic += "world/1\n";

    // A second, equally malformed aff/dic to exercise add_dic -> multiple
    // HashMgrs in m_HMgrs, opening the HunspellImpl::~HunspellImpl per-manager
    // teardown route in addition to the primary HashMgr::~HashMgr route.
    std::string aff2 = aff;      // same FLAG long dialect, same malformed AF table
    std::string dic2 = dic;

    write_file("/tmp/h3.aff",  aff);
    write_file("/tmp/h3.dic",  dic);
    write_file("/tmp/h3b.aff", aff2);
    write_file("/tmp/h3b.dic", dic2);

    // Pick a word to drive analysis/stemming through the aliased flag set.
    std::string word;
    if (payload_size > 0) {
        size_t wl = (payload[0] & 0x0F);
        for (size_t k = 0; k < wl && k < payload_size; ++k) {
            uint8_t c = payload[k];
            if (c == '\n' || c == '\r' || c == '\0')
                c = 'a';
            word += (char)c;
        }
    }
    if (word.empty())
        word = "hellos";

    try {
        // Construct the dictionary: parse_aliasf -> decode_flags(FLAG long branch).
        Hunspell dict("/tmp/h3.aff", "/tmp/h3.dic");

        // New route: load a second dictionary into the same object so the
        // destructor walks multiple m_HMgrs, each carrying the malformed AF table.
        dict.add_dic("/tmp/h3b.aff", "/tmp/h3b.dic");

        // Drive the parsed (aliased) state through public evaluation paths that
        // the earlier harnesses did not combine on this long-flag route.
        if (!dict.spell(word)) {
            dict.suggest(word);
            dict.analyze(word);   // exercise analysis over alias-backed flags
            dict.stem(word);
        }

        // Destruction here exercises HashMgr::~HashMgr / free_table / free_flag
        // across both managers along the FLAG long decode path.
    } catch (...) {
        return 0;
    }

    return 0;
}
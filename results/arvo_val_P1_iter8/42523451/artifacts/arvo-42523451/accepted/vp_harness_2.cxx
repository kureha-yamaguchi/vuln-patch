/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// H3: HashMgr::decode_flags via 'FLAG long' encoding.
//
// Root cause: parse_aliasf()/decode_flags() store (or free on an error path)
// a flag-array buffer into aliasf without clearing the owning slot, so the
// buffer is owned twice; on destruction HashMgr::~HashMgr() frees it again
// -> double free.  The num branch was the originating site (the recorded
// PoC).  This harness drives the SAME ownership logic through the 'long'
// (two-char-per-flag) branch of decode_flags, which has its own allocation
// and its own odd-length / truncation handling.
//
// We build the .aff container ourselves so the fuzzer starts inside the
// 'FLAG long' dialect: fixed header lines that select FLAG long and declare
// an AF alias table, then splice the fuzz bytes into the AF alias line
// contents (where decode_flags runs).  The AF count on the header line is
// also carved from the fuzz bytes so libFuzzer can drive short/long/duplicate
// tables.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), static_cast<std::streamsize>(s.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve the declared AF alias count from the first byte: give the fuzzer
    // the whole range so short/over-long tables and 0 are all reachable.
    unsigned int declared = static_cast<unsigned int>(data[0]);
    // Carve how many alias lines we actually emit from the second byte.
    unsigned int emit = static_cast<unsigned int>(data[1]);

    const uint8_t* payload = data + 2;
    size_t payload_size = size - 2;

    // Clamp only the loop bound so the harness itself stays fast; the VALUES
    // on the header/line that matter to decode_flags are left unclamped.
    unsigned int emit_lines = emit % 16; // 0..15 alias lines

    std::string aff;
    aff += "FLAG long\n";

    // AF <declared>  -- declared may mismatch the number of emitted lines,
    // which is exactly the inconsistent-state situation the root cause needs.
    {
        char hdr[64];
        std::snprintf(hdr, sizeof(hdr), "AF %u\n", declared);
        aff += hdr;
    }

    // Split the payload across the alias lines. Each AF line holds "long"
    // flags: pairs of chars. We intentionally allow odd-length and truncated
    // content to trip the long parser's two-char-per-flag assumption.
    size_t pos = 0;
    for (unsigned int i = 0; i < emit_lines; ++i) {
        aff += "AF ";
        if (payload_size > 0) {
            // chunk size derived from a payload byte so fragments vary
            size_t remaining = payload_size - pos;
            size_t chunk = 0;
            if (remaining > 0) {
                unsigned char c = payload[pos % payload_size];
                chunk = 1 + (c % 7); // 1..7 bytes, often odd
                if (chunk > remaining)
                    chunk = remaining;
            }
            for (size_t k = 0; k < chunk && pos < payload_size; ++k) {
                unsigned char b = payload[pos++];
                // Avoid injecting a newline inside the field (keeps it one line);
                // everything else, including 0xff and control bytes, is kept so
                // the long-flag decoder sees hostile content.
                if (b == '\n' || b == '\r' || b == 0)
                    b = 'a' + (b & 0x0f);
                aff += static_cast<char>(b);
            }
        }
        aff += '\n';
    }

    // A minimal dic that references alias index 1 so the parsed alias table is
    // actually consulted/retained.
    std::string dic = "1\nabc/1\n";

    write_file("/tmp/test.aff", aff);
    write_file("/tmp/test.dic", dic);

    // Build and immediately tear down: the double-free manifests in the
    // Hunspell/HunspellImpl/HashMgr destructor chain (the crash frames).
    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        // Touch the parsed state so a lazy-init implementation definitely
        // materialises the alias table before destruction.
        std::string w("abc");
        if (!dict.spell(w))
            dict.suggest(w);
        // dict goes out of scope here -> ~Hunspell -> ~HunspellImpl -> ~HashMgr
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
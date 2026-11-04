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

// H5: drive the AM (morphological) alias table through Hunspell(aff,dic)
// construction and destruction. parse_aliasm / the aliasm delete[] loop in
// HashMgr::~HashMgr() make the same single-ownership assumption as the AF
// path from the recorded PoC. We build an .aff that declares an AM table with
// a FLAG num encoding and splice fuzz bytes into the AM count and AM lines so
// malformed / short / duplicate AM content exercises the ownership error path.

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), (std::streamsize)content.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve: first byte controls the declared AM count (give full range),
    // second byte controls how many AM lines we actually emit.
    unsigned declared = (unsigned)data[0];      // 0..255 declared AM entries
    unsigned emitted  = (unsigned)data[1];      // 0..255 lines actually written
    const uint8_t* payload = data + 2;
    size_t paylen = size - 2;

    // Build the .aff: force FLAG num dialect (same container as PoC), then an
    // AM alias table whose declared count and per-line bytes come from the fuzzer.
    std::string aff;
    aff += "FLAG num\n";

    // Declared AM count on its header line.
    {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "AM %u\n", declared);
        aff += buf;
    }

    // Emit AM lines, splicing fuzz bytes in so content (including duplicates,
    // junk, empty lines) is controlled by the mutator. Keep it bounded/fast.
    if (emitted > 64) emitted = 64;
    size_t pos = 0;
    for (unsigned i = 0; i < emitted; ++i) {
        aff += "AM ";
        // Take a slice of payload bytes for this line's morphological data.
        size_t take = 1 + (payload && paylen ? (payload[pos % paylen] & 7) : 0);
        for (size_t k = 0; k < take && paylen; ++k) {
            unsigned char c = payload[(pos + k) % paylen];
            // avoid embedding a newline mid-line; let other bytes flow through
            if (c == '\n' || c == '\r' || c == 0)
                c = 'x';
            aff += (char)c;
        }
        pos += take;
        aff += "\n";
    }

    // Also append the tail of the payload raw so the parser sees arbitrary
    // additional affix content after the AM block (more state variation).
    if (paylen) {
        size_t off = pos % paylen;
        aff.append((const char*)payload + off, paylen - off);
    }

    // Minimal dictionary. Reference a numeric flag alias so the dic parse
    // touches the alias machinery too.
    std::string dic = "1\nhello/1\n";

    write_file("/tmp/test_h5.aff", aff);
    write_file("/tmp/test_h5.dic", dic);

    // Construct and then exercise a couple of public entry points before the
    // destructor runs the aliasm delete[] loop. All wrapped per project style.
    try {
        Hunspell dict("/tmp/test_h5.aff", "/tmp/test_h5.dic");

        // New route into the region: drive the loaded (possibly corrupt) alias
        // state through analyze() / stem() before teardown. These exercise the
        // morphological alias lookups that the AM table feeds.
        std::string w = "hello";
        std::vector<std::string> a = dict.analyze(w);
        (void)a;
        std::vector<std::string> s = dict.stem(w);
        (void)s;

        if (!dict.spell(w))
            dict.suggest(w);

        // Destructor runs here -> HashMgr::~HashMgr() -> aliasm delete[] loop.
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, (std::streamsize)n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    const char* data = reinterpret_cast<const char*>(data8);

    if (size < 1)
        return 0;

    // --- reference harness byte-to-API mapping (PRESERVED) ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    // Write the PoC's own aff/dic unchanged so the seed reaches parse_aliasf
    // the same way the reference harness delivers it.
    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // --- EXPLORATION: H3 FLAG long variant aff ---
    // Build a second aff that forces the 'FLAG long' decode_flags branch and
    // splices fuzz bytes into the AF alias lines (odd-length / truncated long
    // flags to trip the two-char-per-flag parser). The controlling fields
    // (alias count, alias contents) come straight from the fuzz bytes.
    {
        std::string laff;
        laff += "SET UTF-8\n";
        laff += "FLAG long\n";

        // alias count carved from fuzz bytes (whole range, unclamped-ish)
        unsigned acount = 2;
        if (affsize >= 1)
            acount = (unsigned char)affbuf[0] & 0x0f; // 0..15 declared count
        {
            char line[32];
            std::snprintf(line, sizeof(line), "AF %u\n", acount);
            laff += line;
        }

        // Emit AF alias lines built from fuzz bytes; let the parser see
        // truncated / odd-length long flags. We deliberately may emit a
        // different number of AF lines than declared.
        size_t pos = (affsize >= 1) ? 1 : 0;
        unsigned emitted = (acount == 0) ? 3 : acount;
        for (unsigned i = 0; i < emitted; ++i) {
            laff += "AF ";
            // take a small slice of fuzz bytes for the flag content
            size_t take = 0;
            if (pos < affsize) {
                take = (unsigned char)affbuf[pos] & 0x07; // 0..7 chars
                ++pos;
            }
            for (size_t k = 0; k < take && pos < affsize; ++k, ++pos) {
                char c = affbuf[pos];
                if (c == '\n' || c == '\r' || c == '\0')
                    c = 'a';
                laff += c;
            }
            laff += "\n";
        }

        write_file("/tmp/test2.aff", laff.data(), laff.size());

        // minimal dic referencing alias 1 by numeric flag (FLAG long path)
        std::string ldic = "1\nhello/1\n";
        write_file("/tmp/test2.dic", ldic.data(), ldic.size());
    }

    // --- Drive the FLAG long variant first (new route into decode_flags
    //     long branch and the HashMgr destructor along a different dialect) ---
    try {
        Hunspell dict2("/tmp/test2.aff", "/tmp/test2.dic");
        // Load the PoC aff/dic as an additional dictionary into the SAME
        // HunspellImpl -> exercises the multi-HMgr teardown loop
        // (HunspellImpl::~HunspellImpl iterates m_HMgrs) with a FLAG long
        // base manager plus the fuzzed aff.
        dict2.add_dic("/tmp/test.aff", "/tmp/test.dic");
        if (!dict2.spell(word))
            dict2.suggest(word);
    } catch (...) {
        return 0;
    }

    // --- Anchor: drive the original PoC aff through the plain constructor,
    //     same as the reference harness, so the recorded seed still crashes
    //     the vulnerable build. ---
    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>
#include <hunspell/hunspell.hxx>

// H5: drive the aliasm (AM) delete[] loop in HashMgr::~HashMgr().
// Keep the reference harness's byte-to-API mapping exactly for the PoC:
//   first byte = word length (treated UNSIGNED to avoid harness-own OOM),
//   then the word bytes, then the remaining bytes split into aff / dic.
// Around that anchor we additionally splice a 'FLAG num' + 'AM <count>'
// header so the fuzzer starts inside the AM-alias dialect and the
// aliasm ownership assumption is exercised on destruction.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // use first byte as len of following word (unsigned, fixes signed-char OOM)
    size_t wordlen = (size_t)(unsigned char)data[0];
    ++data;
    --size;
    if (wordlen > size)
        return 0;

    std::string word(reinterpret_cast<const char*>(data), wordlen);
    data += wordlen;
    size -= wordlen;

    // Split the rest into aff / dic exactly like the reference harness.
    size_t affsize = size / 2;
    std::string affbytes(reinterpret_cast<const char*>(data), affsize);
    size_t dicsize = size - affsize;
    std::string dicbytes(reinterpret_cast<const char*>(data) + affsize, dicsize);

    // EXPLORE: build the AM-alias container in the harness. Emit the fixed
    // header that selects the right dialect, splice the fuzz-controlled aff
    // bytes as the AM alias lines. The 'AM <count>' count is carved from the
    // fuzz bytes so libFuzzer owns the controlling field.
    //
    // We write TWO different .aff files and construct a Hunspell for each:
    //   1) a harness-built AM container (new route: aliasm teardown)
    //   2) the raw fuzz-split aff (anchors the recorded PoC's AF/FLAG path)

    // Carve an AM alias count from the fuzz bytes (whole range, unclamped).
    unsigned amcount = 0;
    if (affsize >= 1) amcount = (unsigned char)affbytes[0];
    // leave some room; allow 0..255 declared vs fewer-than-declared lines.

    // ---- Route 1: harness-built AM container ----
    {
        std::ostringstream aff;
        aff << "FLAG num\n";
        aff << "AM " << amcount << "\n";
        // Emit AM alias lines from the fuzz-controlled aff bytes, one per line,
        // deliberately NOT matching the declared count (short/long/malformed).
        // Split the aff payload on existing newlines, prefixing each with "AM ".
        {
            std::istringstream in(affbytes);
            std::string line;
            size_t emitted = 0;
            while (std::getline(in, line)) {
                aff << "AM " << line << "\n";
                if (++emitted > 64) break; // keep per-input work small
            }
            // also emit a couple of fixed malformed AM lines to stress parse
            aff << "AM foo\n";
            aff << "AM \n";
        }

        std::ofstream afff("/tmp/am_test.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff << aff.str();
        afff.close();

        // minimal dic plus fuzz dic bytes
        std::ofstream dicf("/tmp/am_test.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf << "1\n";
        dicf << "word/1\n";
        dicf.write(dicbytes.data(), (std::streamsize)dicbytes.size());
        dicf.close();

        try {
            Hunspell dict("/tmp/am_test.aff", "/tmp/am_test.dic");
            if (!dict.spell(word))
                dict.suggest(word);
            // destructor runs here -> HashMgr::~HashMgr() aliasm delete[] loop
        } catch (...) {
            return 0;
        }
    }

    // ---- Route 2: anchor the recorded PoC's own AF/FLAG path ----
    // Feed the raw fuzz-split aff/dic exactly as the reference harness would,
    // so the seeded PoC still drives parse_aliasf/decode_flags as designed.
    {
        std::ofstream afff("/tmp/test.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(affbytes.data(), (std::streamsize)affbytes.size());
        afff.close();

        std::ofstream dicf("/tmp/test.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dicbytes.data(), (std::streamsize)dicbytes.size());
        dicf.close();

        try {
            Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
            if (!dict.spell(word))
                dict.suggest(word);
        } catch (...) {
            return 0;
        }
    }

    return 0;
}
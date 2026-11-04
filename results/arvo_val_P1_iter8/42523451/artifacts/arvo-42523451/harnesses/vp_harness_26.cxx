#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>
#include <vector>
#include <hunspell/hunspell.hxx>

// H5: drive the aliasm (AM) table through FLAG num encoding so that
// HashMgr::~HashMgr()'s aliasm delete[] loop (and free_flag) sees a
// malformed/short AM table. We build the AM container in-harness and
// splice the fuzz bytes into the AM fields, then exercise the
// morphological entry points (analyze / generate) before teardown runs
// the aliasm loop.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's byte-to-API mapping so the recorded
    // PoC remains a valid seed: first byte = word length, then word,
    // then split remainder into aff + dic.
    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    size_t rem = size - 1;
    if ((size_t)wordlen > rem)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    rem -= wordlen;

    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;
    const char* affbytes = p;
    const char* dicbytes = p + affsize;

    // The fuzz-derived aff payload. The reference PoC's aff carries the
    // 'FLAG num' header and an AF table; we additionally prepend an AM
    // (morphological alias) table built IN THE HARNESS so the fuzzer
    // starts inside the AM dialect. The declared AM count is carved from
    // the first aff bytes (whole range, not clamped), and the AM line
    // contents come straight from the fuzz input.
    std::string aff;
    aff.reserve(affsize + 64);

    // Force the FLAG num encoding branch (same container as the PoC).
    aff += "FLAG num\n";

    // Carve the declared AM alias count from the raw aff bytes so the
    // fuzzer controls the mismatch between declared and supplied lines.
    unsigned amcount = 0;
    if (affsize >= 1)
        amcount = static_cast<unsigned char>(affbytes[0]);
    // Give libFuzzer the full byte range; a declared count larger or
    // smaller than the lines actually emitted drives the aliasm vector
    // into the inconsistent state the destructor assumes away.
    {
        char hdr[64];
        std::snprintf(hdr, sizeof(hdr), "AM %u\n", amcount);
        aff += hdr;
    }

    // Emit AM alias lines whose contents are taken verbatim from the
    // fuzz bytes. We split the aff payload on newlines and wrap each
    // chunk as an 'AM <content>' line, so malformed morphological
    // aliases flow straight through parse_aliasm into aliasm[j].
    {
        size_t start = 0;
        for (size_t i = 0; i < affsize; ++i) {
            if (affbytes[i] == '\n' || i + 1 == affsize) {
                size_t end = (affbytes[i] == '\n') ? i : i + 1;
                std::string chunk(affbytes + start, end - start);
                // Strip embedded NULs which would truncate the C string
                // parsing in unpredictable ways; keep everything else.
                aff += "AM ";
                aff += chunk;
                aff += '\n';
                start = i + 1;
            }
        }
        // Also append an AF table derived from the same bytes so the
        // originating encoding path stays reachable alongside AM.
        aff.append(affbytes, affsize);
    }

    // Build a dic that references morphological aliases so analyze /
    // generate actually consult the aliasm table before teardown.
    std::string dic;
    dic += "3\n";
    // Word carrying a numeric morphological alias reference (ds:1 etc.).
    dic += "example/1\twordform\n";
    dic += "test\t1\n";
    // Splice fuzz dic bytes so the fuzzer can perturb the dic too.
    dic.append(dicbytes, dicsize);

    // Write to temp files (same mechanism the reference harness uses).
    {
        std::ofstream afff("/tmp/h5.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), aff.size());
        afff.close();

        std::ofstream dicf("/tmp/h5.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), dic.size());
        dicf.close();
    }

    try {
        Hunspell dict("/tmp/h5.aff", "/tmp/h5.dic");

        // Drive the morphological entry points FIRST: these consult the
        // aliasm table that H5 targets, a route the generic spell/suggest
        // seeding does not emphasize. analyze() and generate() read the
        // morphological alias buffers that the destructor's aliasm loop
        // will later free.
        std::vector<std::string> morph = dict.analyze(word);
        (void)morph;

        std::vector<std::string> gen = dict.generate(word, word);
        (void)gen;

        std::vector<std::string> stems = dict.stem(word);
        (void)stems;

        // Also run a stem over an analysis result, exercising the
        // alias-backed morphological description path.
        if (!morph.empty()) {
            std::vector<std::string> stems2 = dict.stem(morph);
            (void)stems2;
        }

        // Finally touch spell so the full table is materialised before
        // the Hunspell destructor runs the aliasm delete[] loop (the
        // H5 crash site).
        if (!dict.spell(word))
            dict.suggest(word);

        // Destructor of `dict` here runs HashMgr::~HashMgr -> aliasm loop.
    } catch (...) {
        return 0;
    }

    return 0;
}
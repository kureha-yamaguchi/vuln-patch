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

// H5: drive the aliasm delete[] loop in HashMgr::~HashMgr() via an
// 'AM <count>' header with FLAG num encoding and malformed/short AM lines.
// The AF-only harnesses never populate aliasm, so this opens a new route
// into the same destructor, and we reach it after a generate() call that
// no accepted harness in this set makes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Carve a controlling AM count from the first byte. Give the whole
    // range (incl. absurd / negative-looking values) to the fuzzer: do
    // NOT clamp it to a "safe" number.
    int amcount = static_cast<int>(static_cast<int8_t>(data[0]));
    const uint8_t *payload = data + 1;
    size_t paylen = size - 1;

    // Build the .aff container in-harness so the fuzzer starts inside the
    // FLAG num / AM-alias dialect instead of discovering it. The fuzz bytes
    // are spliced into the AM alias-line bodies (the fields that matter).
    std::string aff;
    aff += "FLAG num\n";

    // The declared AM count (may disagree with the number of AM lines we
    // actually emit -> short / over-long table == the H5 violation).
    {
        char hdr[64];
        std::snprintf(hdr, sizeof(hdr), "AM %d\n", amcount);
        aff += hdr;
    }

    // Emit AM alias lines whose bodies come straight from the fuzz payload.
    // Split the payload on newlines so mutations control how many lines
    // exist and what each contains. Deliberately emit FEWER (or more) than
    // declared so the aliasm vector is left in an inconsistent state.
    {
        size_t i = 0;
        int emitted = 0;
        // cap the number of emitted lines so per-input work stays small
        const int kMaxLines = 32;
        while (i < paylen && emitted < kMaxLines) {
            size_t j = i;
            while (j < paylen && payload[j] != '\n')
                ++j;
            std::string body(reinterpret_cast<const char *>(payload + i), j - i);
            // strip embedded NULs that would truncate the FileMgr line read
            for (size_t k = 0; k < body.size(); ++k)
                if (body[k] == '\0') body[k] = ' ';
            aff += "AM ";
            aff += body;
            aff += '\n';
            ++emitted;
            i = (j < paylen) ? j + 1 : j;
        }
        // If the payload had no content, still emit one short line so a
        // declared count > 0 is under-satisfied.
        if (emitted == 0)
            aff += "AM foo\n";
    }

    // Also append an AF table referencing some of the same material, to
    // let the AM and AF teardown loops interact. Keep it tiny.
    aff += "AF 1\n";
    aff += "AF 1\n";

    // Minimal dictionary referencing alias index 1 so morphological /
    // alias lookup exercises the aliasm/aliasf slots before teardown.
    std::string dic;
    dic += "1\n";
    dic += "word/1\n";

    // Write to temp files the same way the reference harness feeds the API.
    {
        std::ofstream afff("/tmp/h5.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), static_cast<std::streamsize>(aff.size()));
        afff.close();

        std::ofstream dicf("/tmp/h5.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), static_cast<std::streamsize>(dic.size()));
        dicf.close();
    }

    try {
        // Construct -> this runs parse_aliasm/parse_aliasf, populating the
        // aliasm vector that ~HashMgr's delete[] loop will later free.
        Hunspell dict("/tmp/h5.aff", "/tmp/h5.dic");

        // NEW ROUTE: drive the parsed (aliasm-bearing) state through
        // morphological entry points the accepted set does not call here.
        // These touch the alias tables while the object is alive, before
        // the destructor runs the aliasm teardown loop.
        std::string w("word");

        // morph / generate are public entry points not in the accepted
        // 'already call' list for this set.
        std::vector<std::string> gen = dict.generate(w, w);
        (void)gen;

        std::vector<std::string> gen2 = dict.generate("word", std::vector<std::string>{std::string("word")});
        (void)gen2;

        std::string morphres = dict.morph(w);
        (void)morphres;

        // Then run analysis/stem too so more alias slots are dereferenced.
        std::vector<std::string> an = dict.analyze(w);
        (void)an;

        // dict goes out of scope here -> ~Hunspell -> ~HunspellImpl ->
        // ~HashMgr, which runs the aliasm delete[] loop (the H5 site).
    } catch (...) {
        return 0;
    }

    return 0;
}
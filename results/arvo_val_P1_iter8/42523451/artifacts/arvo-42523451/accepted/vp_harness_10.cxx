#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

// H6: HashMgr::free_table — dic words carry numeric flag-alias references
// built from malformed AF lines (FLAG num). On destruction free_table frees
// the hash-entry chains (whose astr may alias an aliasf buffer) and the
// aliasf loop frees the same buffer again.
//
// Route divergence: we build a real .dic whose word entries reference AF
// alias indices, and we drive the parsed state through generate()/stem()
// (generate is not called by any accepted harness) before the destructor
// runs free_table.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), (std::streamsize)s.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve controlling fields explicitly, giving the fuzzer the whole range.
    // b0: declared AF alias count (header "AF N") — do NOT clamp.
    // b1: number of AF alias lines actually emitted.
    // b2: alias index referenced by dic words (may be out of range).
    // b3: word length budget.
    uint8_t declared_count = data[0];
    uint8_t emitted_lines  = data[1];
    uint8_t ref_index      = data[2];
    uint8_t wordlen        = data[3];
    data += 4;
    size -= 4;

    // Remaining bytes are the raw payload spliced into AF-line flag fields
    // and into the dic words. The fuzzer owns these bytes.
    std::string payload((const char*)data, size);

    // Build the .aff in the FLAG num dialect (same dialect as the PoC).
    std::string aff;
    aff += "FLAG num\n";
    {
        char hdr[64];
        snprintf(hdr, sizeof(hdr), "AF %u\n", (unsigned)declared_count);
        aff += hdr;
    }

    // Emit AF alias lines. Each line's flag field comes from fuzz payload so
    // decode_flags sees controlled (possibly malformed: 0xff, negatives,
    // too-many/too-few) values — the same decode_flags/parse_aliasf path that
    // populates aliasf buffers that free_table's entry chains may alias.
    size_t p = 0;
    unsigned lines = emitted_lines;
    if (lines > 64) lines = 64; // keep per-input work small
    for (unsigned i = 0; i < lines; ++i) {
        aff += "AF ";
        // take a small slice of payload as the flag list for this alias
        size_t take = 0;
        while (p < payload.size() && take < 8) {
            char c = payload[p++];
            if (c == '\n' || c == '\r') break;
            aff += c;
            ++take;
        }
        if (take == 0) {
            // fall back to a numeric-ish token so the line is non-empty
            aff += "1";
        }
        aff += "\n";
    }

    // Build the .dic: words that reference AF alias indices via "word/<idx>".
    // free_table walks these entry chains at teardown; their astr may alias
    // an aliasf[idx] buffer that the aliasf loop then frees a second time.
    std::string dic;
    dic += "4\n";

    // Primary fuzzer-owned word.
    std::string word;
    {
        unsigned wl = wordlen;
        for (unsigned i = 0; i < wl && p < payload.size(); ++i) {
            char c = payload[p++];
            if (c == '\n' || c == '\r' || c == '/' || c == '\0')
                c = 'x';
            word += c;
        }
        if (word.empty())
            word = "word";
    }
    {
        char line[128];
        snprintf(line, sizeof(line), "%s/%u\n", word.c_str(), (unsigned)ref_index);
        dic += line;
    }

    // A couple of extra entries referencing alias indices to grow the hash
    // chains that free_table must free.
    {
        char line[64];
        snprintf(line, sizeof(line), "alpha/%u\n", (unsigned)ref_index);
        dic += line;
        snprintf(line, sizeof(line), "beta/%u\n", (unsigned)declared_count);
        dic += line;
        dic += "gamma\n";
    }

    write_file("/tmp/h6.aff", aff);
    write_file("/tmp/h6.dic", dic);

    try {
        Hunspell dict("/tmp/h6.aff", "/tmp/h6.dic");

        // Drive the parsed state through entry points before teardown.
        // generate() is NOT called by any accepted harness — new route.
        std::vector<std::string> gen = dict.generate(word, "alpha");
        (void)gen;

        std::vector<std::string> gen2 = dict.generate(word, word);
        (void)gen2;

        // stem + analyze touch the same alias-backed flag arrays.
        std::vector<std::string> st = dict.stem(word);
        (void)st;
        std::vector<std::string> an = dict.analyze(word);
        (void)an;

        // Spell/suggest keep the path warm.
        if (!dict.spell(word))
            dict.suggest(word);

        // Destructor runs here: free_table() then the aliasf delete[] loop.
    } catch (...) {
        return 0;
    }

    return 0;
}
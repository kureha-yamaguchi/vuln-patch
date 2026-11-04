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

// Write a buffer to a path, returns false on failure.
static bool write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (!f) return false;
    f.write(content.data(), (std::streamsize)content.size());
    f.close();
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve a word length from the first byte (mirror reference mapping spirit).
    size_t wordlen = (size_t)data[0];
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        wordlen = rem;
    std::string word((const char*)p, wordlen);
    p += wordlen;
    rem -= wordlen;

    // The remaining bytes are the raw flag payload spliced into AF alias lines.
    // These bytes are fully fuzzer-owned: invalid UTF-8 sequences (0xff etc.)
    // reach the FLAG UTF-8 branch of HashMgr::decode_flags via parse_aliasf.
    std::string payload((const char*)p, rem);

    // Build an aff file that forces the FLAG UTF-8 encoding branch.
    // Header is fixed so the fuzzer starts inside the right dialect; the
    // controlling fields (AF count, AF alias bodies) carry the fuzz bytes
    // unclamped.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "FLAG UTF-8\n";

    // Declared alias count carved from the payload (unclamped first byte, or
    // default). Deliberately may mismatch the number of AF lines we emit.
    unsigned declared = 1;
    size_t off = 0;
    if (!payload.empty()) {
        declared = (unsigned)(unsigned char)payload[0];
        off = 1;
    }
    {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "AF %u\n", declared);
        aff += buf;
    }

    // Split the rest of the payload into AF alias lines on newline boundaries,
    // emitting each remaining byte run as an "AF <bytes>" line. Invalid UTF-8
    // survives verbatim into decode_flags.
    {
        std::string rest = payload.substr(off);
        size_t start = 0;
        int emitted = 0;
        while (start <= rest.size() && emitted < 64) {
            size_t nl = rest.find('\n', start);
            std::string line;
            if (nl == std::string::npos) {
                line = rest.substr(start);
                start = rest.size() + 1;
            } else {
                line = rest.substr(start, nl - start);
                start = nl + 1;
            }
            aff += "AF ";
            aff += line;
            aff += "\n";
            ++emitted;
            if (nl == std::string::npos)
                break;
        }
        // Ensure at least one AF alias line even if payload was empty.
        if (emitted == 0)
            aff += "AF \xff\n";
    }

    // A minimal UTF-8 dictionary that references alias index 1, so flag-alias
    // resolution is actually exercised on the parsed aliasf table.
    std::string dic =
        "2\n"
        "foo/1\n"
        "bar/1\n";

    if (!write_file("/tmp/h4_test.aff", aff))
        return 0;
    if (!write_file("/tmp/h4_test.dic", dic))
        return 0;

    try {
        Hunspell dict("/tmp/h4_test.aff", "/tmp/h4_test.dic");

        // NEW ROUTE: drive the parsed UTF-8/alias state through public entry
        // points not exercised by earlier harnesses in this set, before the
        // destructor reproduces the known teardown double-free.
        const char* enc = dict.get_dic_encoding();
        (void)enc;

        std::string w = word.empty() ? std::string("foo") : word;

        // Spell / analyze / stem all consume the flag-alias tables built by
        // decode_flags under FLAG UTF-8.
        if (!dict.spell(w)) {
            std::vector<std::string> sugg = dict.suggest(w);
            (void)sugg;
        }

        std::vector<std::string> an = dict.analyze(w);
        (void)an;

        std::vector<std::string> st = dict.stem(w);
        (void)st;

        // add_dic path: load the same corrupt aff/dic into an additional
        // HashMgr inside the same HunspellImpl, so the destructor iterates
        // multiple managers over the (potentially) doubly-owned alias buffers.
        dict.add_dic("/tmp/h4_test.aff");

        std::vector<std::string> an2 = dict.analyze(w);
        (void)an2;

        // dict destructor runs here -> HunspellImpl::~HunspellImpl ->
        // HashMgr::~HashMgr -> free_table / aliasf delete[] loop.
    } catch (...) {
        return 0;
    }

    return 0;
}
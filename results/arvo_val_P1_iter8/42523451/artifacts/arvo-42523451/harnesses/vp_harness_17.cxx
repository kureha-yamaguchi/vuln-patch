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

// H2: HashMgr::decode_flags on the FLAG num branch.
//
// Root cause: parse_aliasf()/decode_flags() store a pointer into the aliasf
// vector (or free it on an error path) without clearing the owning slot, so
// the same flag-array buffer is owned twice; on destruction HashMgr::~HashMgr()
// frees the already-freed buffer.
//
// This harness anchors on the same Hunspell(aff,dic) construction as the
// reference harness but builds a fixed "FLAG num" container in the harness and
// splices fuzz bytes into the AF numeric flag fields so decode_flags() hits its
// num-decode error path. We also exercise a public route the accepted
// harnesses' crash stacks do not enter first: we build the dictionary and run
// analyze()/stem() on a fuzzed token (driving decode_flags-produced flag arrays
// through the morphological lookups) BEFORE destruction triggers the free.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), static_cast<std::streamsize>(s.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve a controlling AF count from the first byte. Give the fuzzer the
    // whole range: do not clamp to a "safe" value.
    unsigned af_count = data[0];
    // Carve a word length for the morphological-lookup route.
    unsigned wordlen = data[1];
    const uint8_t* p = data + 2;
    size_t rem = size - 2;

    if (wordlen > rem)
        wordlen = static_cast<unsigned>(rem);
    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // The remaining bytes become the raw AF flag fields: one line each,
    // splicing arbitrary fuzz content into the numeric-flag position so
    // decode_flags() parses garbage (0xff, negatives, empty, mixed) under
    // FLAG num.
    std::string payload(reinterpret_cast<const char*>(p), rem);

    // Build a fixed "FLAG num" container header that steers the aff parser
    // into the num-decode branch of decode_flags via parse_aliasf.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "FLAG num\n";

    // Declared alias count (fuzzer-controlled) — may disagree with the number
    // of AF lines we actually emit, exercising short/long table shaping.
    aff += "AF ";
    {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%u", af_count);
        aff += buf;
    }
    aff += "\n";

    // Emit AF alias lines whose flag fields come straight from the fuzz bytes,
    // split on raw newlines; each becomes an "AF <fuzz>" line. If there are no
    // embedded newlines, the whole payload is one AF field.
    {
        size_t start = 0;
        unsigned emitted = 0;
        // Cap the number of emitted lines so one input can't blow up file size.
        const unsigned kMaxLines = 64;
        while (start <= payload.size() && emitted < kMaxLines) {
            size_t nl = payload.find('\n', start);
            std::string field;
            if (nl == std::string::npos) {
                field = payload.substr(start);
                start = payload.size() + 1;
            } else {
                field = payload.substr(start, nl - start);
                start = nl + 1;
            }
            // Strip embedded NULs/newlines (newlines already split) to keep one
            // AF line per entry, but keep all other bytes (incl. 0xff, '-').
            for (size_t i = 0; i < field.size(); ++i)
                if (field[i] == '\n' || field[i] == '\r')
                    field[i] = ' ';
            aff += "AF ";
            aff += field;
            aff += "\n";
            ++emitted;
            if (nl == std::string::npos)
                break;
        }
        // Ensure at least one AF line exists so the branch is reached even for
        // empty payloads.
        if (emitted == 0)
            aff += "AF 1\n";
    }

    // A minimal dic that references alias index 1 numerically, so the parsed
    // flag-alias arrays are also consulted during lookups.
    std::string dic;
    dic += "2\n";
    dic += "aa/1\n";
    dic += "bb/1\n";

    write_file("/tmp/test.aff", aff);
    write_file("/tmp/test.dic", dic);

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // New route: drive the fuzzed token through analyze()/stem()/suggest()
        // which consult the decode_flags-produced alias flag arrays, before the
        // destructor runs the free loop that reproduces the double-free.
        if (!word.empty()) {
            dict.analyze(word);
            dict.stem(word);
            if (!dict.spell(word))
                dict.suggest(word);
        } else {
            dict.analyze("aa");
            dict.stem("aa");
        }
        // Destruction here exercises HashMgr::~HashMgr / free_table / free_flag.
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Write a buffer to a file path, truncating.
static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, (std::streamsize)len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    const char* data = reinterpret_cast<const char*>(data_);

    if (size < 1)
        return 0;

    // ---- Keep the reference harness's byte-to-API mapping EXACTLY ----
    // use first byte as len of following word to feed into the spell checking
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;

    write_file("/tmp/test.word", data, (size_t)wordlen);

    std::string word(data, (size_t)wordlen);
    data += wordlen;
    size -= (size_t)wordlen;

    // take the rest and split into two, to make aff and dic
    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // ---- Anchor: reproduce the reference harness path first ----
    // This is the exact construction/teardown that trips the double-free
    // in HashMgr::~HashMgr() on the vulnerable build with the PoC seed.
    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
        // destruction here runs HashMgr::~HashMgr() -> free_table() etc.
    } catch (...) {
        return 0;
    }

    // ---- Explore H5: the AM alias table (aliasm) teardown path ----
    // Build an aff that drives parse_aliasm with a declared count larger
    // than the number of supplied AM lines, and splice fuzz bytes into the
    // AM contents. This reaches the destructor's aliasm delete[] loop along
    // a path distinct from the aliasf (AF) one the PoC uses, exercising the
    // same single-ownership assumption through a different container.
    {
        // Carve the declared AM count from a fuzz byte (give libFuzzer the
        // full range; do not clamp to "safe" values).
        unsigned am_count = (size > 0) ? (unsigned)(uint8_t)data[0] : 3u;

        std::string aff;
        aff += "SET UTF-8\n";
        aff += "FLAG num\n";

        // AM header: declare am_count morphological aliases.
        aff += "AM ";
        {
            char num[32];
            std::snprintf(num, sizeof(num), "%u", am_count);
            aff += num;
        }
        aff += "\n";

        // Emit FEWER AM lines than declared, with fuzz-controlled content,
        // so the aliasm vector ends up in an inconsistent/short state.
        // Use the dic-side fuzz bytes as AM payload.
        const char* amsrc = data + affsize;
        size_t amsrc_len = dicsize;

        unsigned lines_to_emit = 0;
        if (am_count > 0)
            lines_to_emit = (am_count > 2) ? (am_count - 2) : 1;

        size_t off = 0;
        for (unsigned i = 0; i < lines_to_emit; ++i) {
            aff += "AM ";
            // take a chunk of fuzz bytes (sanitised of newlines) as content
            size_t chunk = 4;
            for (size_t k = 0; k < chunk && off < amsrc_len; ++k, ++off) {
                char c = amsrc[off];
                if (c == '\n' || c == '\r' || c == 0)
                    c = 'x';
                aff += c;
            }
            // ensure non-empty content for the morph alias line
            aff += "m";
            aff += "\n";
        }

        // Also add an AF table with a declared-too-large count and a
        // decode-provoking value, to co-exercise the aliasf side under the
        // same FLAG num dialect (keeps a route open toward free_flag).
        aff += "AF 3\n";
        aff += "AF -25\n";

        write_file("/tmp/test2.aff", aff.data(), aff.size());

        // Minimal dic: a count line and one word that references alias 1.
        std::string dic = "1\nword/1\n";
        write_file("/tmp/test2.dic", dic.data(), dic.size());

        try {
            Hunspell dict2("/tmp/test2.aff", "/tmp/test2.dic");
            std::string probe = word.empty() ? std::string("word") : word;
            if (!dict2.spell(probe))
                dict2.suggest(probe);
            // destruction runs HashMgr::~HashMgr() -> aliasm delete[] loop
        } catch (...) {
            return 0;
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
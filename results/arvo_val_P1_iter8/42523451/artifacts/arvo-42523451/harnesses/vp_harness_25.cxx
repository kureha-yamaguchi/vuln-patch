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

// Write a buffer to a file path.
static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* bytes, size_t bsize) {
    // Preserve the reference harness's byte-to-API mapping EXACTLY so the
    // recorded PoC remains valid.  (reference used `const char*`)
    const char* data = reinterpret_cast<const char*>(bytes);
    size_t size = bsize;

    if (size < 1)
        return 0;

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split remainder into aff and dic, exactly like the reference harness.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affdata = data;
    const char* dicdata = data + affsize;

    // ---- Route 1: anchor (reference mapping) ----
    // Write the fuzz bytes verbatim as the primary aff/dic so the PoC drives
    // parse_aliasf/decode_flags -> HashMgr::~HashMgr the same way as before.
    write_file("/tmp/test.aff", affdata, affsize);
    write_file("/tmp/test.dic", dicdata, dicsize);

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    } catch (...) {
        return 0;
    }

    // ---- Route 2: AM alias container (H5) ----
    // Build a FLAG num aff whose header declares an AM table, then splice the
    // fuzz-controlled bytes into the AM alias lines.  A short/malformed AM
    // table leaves aliasm[] in an inconsistent state so the destructor's
    // aliasm delete[] loop runs over doubly-owned / dangling buffers.
    //
    // The AM count is carved directly from the fuzz bytes (unclamped) so the
    // fuzzer can drive declared-vs-actual mismatches.
    {
        // Carve a declared AM count from the fuzz bytes.
        unsigned amcount = 0;
        if (affsize >= 1)
            amcount = (unsigned)(unsigned char)affdata[0];
        // allow large declared counts

        std::string aff2;
        aff2 += "FLAG num\n";
        {
            char hdr[64];
            std::snprintf(hdr, sizeof(hdr), "AM %u\n", amcount);
            aff2 += hdr;
        }
        // Emit AM alias lines sourced from the fuzz payload.  We deliberately
        // emit a DIFFERENT (often fewer) number of lines than declared, and
        // let the fuzz content (possibly containing 0xff, numbers, newlines)
        // flow straight into them.
        {
            std::string payload(affdata, affsize);
            // Turn payload into a sequence of "AM <stuff>\n" lines, but keep
            // raw bytes so 0xff / numeric / malformed content survives.
            std::string cur;
            size_t emitted = 0;
            for (size_t i = 0; i < payload.size(); ++i) {
                char c = payload[i];
                if (c == '\n') {
                    aff2 += "AM ";
                    aff2 += cur;
                    aff2 += "\n";
                    cur.clear();
                    ++emitted;
                } else {
                    cur += c;
                }
            }
            if (!cur.empty()) {
                aff2 += "AM ";
                aff2 += cur;
                aff2 += "\n";
                ++emitted;
            }
            // Ensure at least one AM line so the parse branch is taken even
            // when the payload has no newlines.
            if (emitted == 0) {
                aff2 += "AM foo\n";
            }
        }

        // Minimal dic that references morphological aliases numerically, so
        // that corrupt aliasm entries can be touched during load.
        std::string dic2;
        dic2 += "3\n";
        dic2 += "word/1\n";
        dic2 += "other/2\n";
        dic2 += "third/3\n";

        write_file("/tmp/test_am.aff", aff2.data(), aff2.size());
        write_file("/tmp/test_am.dic", dic2.data(), dic2.size());

        try {
            Hunspell amdict("/tmp/test_am.aff", "/tmp/test_am.dic");
            // Exercise the dictionary so entries/alias pointers are built.
            std::string w = word.empty() ? std::string("word") : word;
            if (!amdict.spell(w)) {
                amdict.suggest(w);
            }
            amdict.analyze(w);
            amdict.stem(w);

            // NEW ROUTE: add_dic feeds a SECOND corrupt AM-containing
            // dictionary into the same HunspellImpl, so HunspellImpl's
            // m_HMgrs loop deletes multiple HashMgrs each carrying the same
            // aliasm ownership assumption.
            amdict.add_dic("/tmp/test_am.dic");
            amdict.spell(w);
            // destructor runs here -> aliasm delete[] loop (H5)
        } catch (...) {
            return 0;
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* H4: HashMgr::parse_aliasm() — AM morphological alias table route.
 *
 * Anchor: keep the reference harness's exact byte-to-API mapping so the
 * recorded AF-table PoC still crashes the vulnerable build at ~HashMgr.
 * Explore: additionally build an AM (morphological alias) table container
 * from the fuzz bytes and destroy a Hunspell over it, driving the aliasm[]
 * ownership/double-free assumption along parse_aliasm instead of parse_aliasf.
 */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (len)
        f.write(buf, (std::streamsize)len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* rawdata, size_t rawsize) {
    const char* data = reinterpret_cast<const char*>(rawdata);
    size_t size = rawsize;

    if (size < 1)
        return 0;

    /* ---- ANCHOR: reference harness byte-to-API mapping (verbatim) ---- */
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > (int)size || wordlen < 0)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    const char* affbuf = data;
    size_t dicsize = size - affsize;
    const char* dicbuf = data + affsize;

    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
        // dict destroyed here -> ~Hunspell -> ~HunspellImpl -> ~HashMgr
        // (this reproduces the anchored route if the aff carries an AF table)
    }

    /* ---- EXPLORE: build an AM morphological alias container ---- */
    /* We carve the AM table controlling fields explicitly from the fuzz bytes
     * and splice them into a fixed scaffold so the library takes the
     * parse_aliasm branch. The declared AM count, AM morph strings and the
     * dic word's morph-index references are all fuzzer-controlled and NOT
     * clamped to in-range values, so the count-vs-contents / borrowed-pointer
     * ownership assumption in parse_aliasm + ~HashMgr's aliasm free loop can
     * be violated. */
    {
        // Carve a declared AM count from the aff bytes (first available byte),
        // leaving it fully fuzzer-controlled (may mismatch actual lines).
        unsigned char rawcount = affsize > 0 ? (unsigned char)affbuf[0] : 3u;
        int declared = (int)rawcount;        // full 0..255 range, uncapped
        // Number of AM lines we actually emit: derived from a *different*
        // byte so count and contents can disagree.
        unsigned char rawlines = affsize > 1 ? (unsigned char)affbuf[1] : 2u;
        int lines = (int)(rawlines % 16);    // keep emission bounded/fast

        std::string aff;
        // Minimal valid affix header. SET + the AM alias table.
        aff += "SET UTF-8\n";
        aff += "AM ";
        {
            char num[16];
            std::snprintf(num, sizeof(num), "%d", declared);
            aff += num;
        }
        aff += "\n";

        // Emit AM lines; their morph payloads come straight from fuzz bytes.
        size_t pos = 2;
        for (int i = 0; i < lines; ++i) {
            aff += "AM ";
            // Take a short slice of aff bytes as the morph string; if we run
            // out, use a small synthetic token so a line still exists.
            if (pos < affsize) {
                size_t take = (size_t)((unsigned char)affbuf[pos] % 8) + 1;
                pos++;
                size_t end = pos + take;
                if (end > affsize) end = affsize;
                for (size_t k = pos; k < end; ++k) {
                    char c = affbuf[k];
                    // avoid embedding newlines/NULs inside a single AM line
                    if (c == '\n' || c == '\r' || c == '\0')
                        c = 'x';
                    aff += c;
                }
                pos = end;
            } else {
                aff += "po:noun";
            }
            aff += "\n";
        }

        // Dic file: a count line, then one or more words that reference AM
        // morphological alias indices via the trailing numeric field.
        std::string dic;
        dic += "2\n";
        // Word referencing an AM index taken from the dic bytes (uncapped).
        {
            unsigned char ridx = dicsize > 0 ? (unsigned char)dicbuf[0] : 1u;
            char line[64];
            // "word  <idx>" : the number after whitespace is a morph-alias ref
            std::snprintf(line, sizeof(line), "hello %u\n", (unsigned)ridx);
            dic += line;
        }
        {
            unsigned char ridx2 = dicsize > 1 ? (unsigned char)dicbuf[1] : 2u;
            char line[64];
            std::snprintf(line, sizeof(line), "world/A %u\n", (unsigned)ridx2);
            dic += line;
        }

        write_file("/tmp/test_am.aff", aff.data(), aff.size());
        write_file("/tmp/test_am.dic", dic.data(), dic.size());

        Hunspell amdict("/tmp/test_am.aff", "/tmp/test_am.dic");

        // Drive real queries through the AM-aliased dictionary so entries are
        // actually materialised, then let destruction hit parse_aliasm's
        // aliasm[] free loop in ~HashMgr.
        std::string probe = word.empty() ? std::string("hello") : word;
        if (!amdict.spell(probe)) {
            amdict.suggest(probe);
            // morphological analysis exercises astr/morph fields directly
            amdict.analyze(probe);
            amdict.stem(probe);
        } else {
            amdict.analyze(probe);
            amdict.stem(probe);
        }
        // amdict destroyed here -> ~HashMgr -> aliasm[] delete loop (H4 site)
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
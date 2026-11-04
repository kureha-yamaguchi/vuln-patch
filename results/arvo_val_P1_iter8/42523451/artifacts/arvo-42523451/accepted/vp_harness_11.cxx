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

/*
 * H7 harness: HashMgr::free_flag.
 *
 * Root cause: parse_aliasf()/decode_flags() store a pointer into the aliasf
 * vector (or free it on an error path) without clearing the owning slot, so the
 * same flag-array buffer is owned twice. On destruction the flag buffers are
 * freed through free_table()/free_flag() and then again through the aliasf
 * delete[] loop.
 *
 * This harness differs from the free_table / plain-destructor harnesses by
 * driving the aliased flag buffers through free_flag(), which runs when
 * dictionary entries carry flag arrays (astr/alen) that alias an aliasf buffer.
 * To make the dic entries carry such flag arrays we add dictionary words that
 * reference AF alias indices numerically (FLAG num + "/<index>" morphology), so
 * that at teardown free_table() -> free_flag() frees the per-entry flag array
 * that was aliased from aliasf.
 *
 * We emit a fixed FLAG num .aff skeleton with an AF alias table and splice the
 * fuzz bytes into the AF line bodies and the dic word/flag fields, giving
 * libFuzzer the full byte range on the controlling alias-index fields.
 *
 * Byte-to-API mapping is kept compatible with the reference harness: the fuzz
 * bytes are spliced raw (no re-encoding, no length prefix) into the aff/dic
 * text that Hunspell parses.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Split the fuzz bytes into two raw payloads: one that drives the AF alias
    // table bodies and one that drives the dic entries' flag references.
    size_t half = size / 2;
    std::string afBody(reinterpret_cast<const char*>(data), half);
    std::string dicBody(reinterpret_cast<const char*>(data) + half, size - half);

    // Build the .aff: FLAG num encoding with an AF alias table.
    // The AF alias bodies carry raw fuzz bytes so decode_flags sees arbitrary
    // (possibly malformed / negative / 0xff) numeric flag content, exactly the
    // controlling fields called out in the root-cause statement.
    std::string aff;
    aff += "FLAG num\n";
    aff += "AF 4\n";
    // Four AF alias lines. Each body is a slice of the fuzz input so the fuzzer
    // can vary the decoded flag arrays (and trigger the error/partial-alloc
    // paths in decode_flags).
    {
        size_t n = afBody.size();
        size_t q = n / 4;
        for (int i = 0; i < 4; ++i) {
            size_t b = (size_t)i * q;
            size_t e = (i == 3) ? n : b + q;
            std::string slice = (b <= e && b <= n)
                                    ? afBody.substr(b, (e > n ? n : e) - b)
                                    : std::string();
            // keep the body on a single line (newlines terminate the AF entry)
            for (char &c : slice)
                if (c == '\n' || c == '\r')
                    c = ' ';
            aff += "AF ";
            aff += slice;
            aff += "\n";
        }
    }

    // Build the .dic: word entries that reference AF alias indices numerically.
    // With FLAG num, "word/N" attaches alias N's flag array to the entry, so at
    // teardown the entry's flag buffer aliases aliasf[N-1] and free_flag frees
    // what the aliasf loop frees again.
    std::string dic;
    dic += "4\n";
    {
        // Derive the numeric alias references from the dic fuzz bytes so the
        // fuzzer controls which alias index each entry claims to own.
        const char* words[4] = {"alpha", "beta", "gamma", "delta"};
        size_t n = dicBody.size();
        for (int i = 0; i < 4; ++i) {
            unsigned char refbyte = (n > 0) ? (unsigned char)dicBody[(size_t)i % n] : 1;
            // map byte to an alias index; allow out-of-range refs too so the
            // error paths get exercised, but keep it a parseable number.
            int ref = (int)refbyte;
            dic += words[i];
            dic += "/";
            dic += std::to_string(ref);
            dic += "\n";
        }
        // Append a raw-fuzz dic tail so mutations can also create malformed
        // entries with their own numeric flag references.
        if (!dicBody.empty()) {
            std::string tail = dicBody;
            for (char &c : tail)
                if (c == '\0')
                    c = ' ';
            dic += "epsilon/";
            dic += tail;
            dic += "\n";
        }
    }

    std::ofstream afff("/tmp/test.aff",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    afff.write(aff.data(), aff.size());
    afff.close();

    std::ofstream dicf("/tmp/test.dic",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dicf.write(dic.data(), dic.size());
    dicf.close();

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Drive real work through the parsed state before teardown so that on a
        // fixed build the harness keeps exploring. Querying the exact words that
        // reference aliases forces the entry flag arrays (aliasing aliasf
        // buffers) to be consulted, which keeps free_flag on the teardown path.
        const char* probes[5] = {"alpha", "beta", "gamma", "delta", "epsilon"};
        for (int i = 0; i < 5; ++i) {
            std::string w(probes[i]);
            if (!dict.spell(w)) {
                dict.suggest(w);
                dict.analyze(w);
                dict.stem(w);
            }
        }
        // Destructor runs here: free_table() -> free_flag() on each entry's
        // flag array, then the aliasf delete[] loop — the H7 double-free site.
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
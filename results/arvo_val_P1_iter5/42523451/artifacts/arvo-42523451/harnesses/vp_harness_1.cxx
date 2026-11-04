/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* H2: HashMgr::decode_flags() via AF alias table with FLAG num.
 *
 * Root cause under test: with an AF alias table in use, hentry->astr is a
 * BORROWED pointer into aliasf[] (owned by the HashMgr). free_table() frees
 * it believing the entry owns it, and ~HashMgr frees aliasf[] again -> double
 * free. decode_flags() is the frame (#4) that hands the aliased astr pointer
 * to an entry; a negative / out-of-range alias index ('AF -25', 'AF \xff',
 * word/-25) violates the "index is in range / pointer is owned" assumption.
 *
 * This harness builds the FLAG num + AF dialect container itself so the fuzzer
 * starts inside the right branch, and lets libFuzzer own the AF count, the
 * per-alias flag lists, and the dic word's alias index. Construction of the
 * aff/dic bytes follows the reference harness's file-based mapping (so the
 * recorded PoC remains a valid seed), while we exercise decode_flags along the
 * alias path during load and then destroy the Hunspell object to reach
 * HashMgr::~HashMgr / free_table.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Carve: first byte = word length (same role as reference harness), then
    // the word bytes, then the remaining bytes are spliced into the AF/DIC
    // fields that drive decode_flags along the alias path.
    size_t wordlen = data[0];
    const uint8_t *p = data + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        wordlen = rem;

    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // Split the rest into two field-payloads: one shaping the AF alias lines,
    // one shaping the dic word's flag/alias-index field. We give libFuzzer the
    // whole byte range for these (no clamping to "safe" alias indices).
    size_t half = rem / 2;
    std::string afBytes(reinterpret_cast<const char*>(p), half);
    std::string dicFlag(reinterpret_cast<const char*>(p + half), rem - half);

    // Build the aff file: fix the dialect header (FLAG num + AF table) so the
    // ALIAS flag-type branch in decode_flags is taken, then splice fuzz bytes
    // into the AF alias entries. The declared AF count is also fuzz-controlled
    // via the first afBytes byte, so count-vs-contents mismatches surface too.
    std::string aff;
    aff += "FLAG num\n";

    unsigned afCount = 0;
    size_t afPos = 0;
    if (!afBytes.empty()) {
        afCount = static_cast<unsigned char>(afBytes[0]);
        afPos = 1;
    }
    {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "AF %u\n", afCount);
        aff += buf;
    }

    // Emit AF alias lines from the fuzz payload. Each line's flag list is taken
    // directly from fuzz bytes (newline-delimited) so decode_flags sees
    // arbitrary numeric flag tokens, including negatives / overflow / junk.
    {
        // Emit a fixed small number of AF lines regardless of declared count,
        // so count != contents is possible. Pull line contents from afBytes.
        const int kLines = 4;
        size_t chunk = (afBytes.size() > afPos) ? (afBytes.size() - afPos) : 0;
        size_t per = (chunk >= (size_t)kLines) ? chunk / kLines : 1;
        for (int i = 0; i < kLines; ++i) {
            aff += "AF ";
            size_t start = afPos + (size_t)i * per;
            if (start < afBytes.size()) {
                size_t len = per;
                if (start + len > afBytes.size())
                    len = afBytes.size() - start;
                for (size_t j = 0; j < len; ++j) {
                    char c = afBytes[start + j];
                    if (c == '\n' || c == '\r')
                        c = ' ';
                    aff += c;
                }
            } else {
                // fallback token so the line is non-empty
                char buf[16];
                std::snprintf(buf, sizeof(buf), "%d", (i % 2) ? -25 : 65511);
                aff += buf;
            }
            aff += '\n';
        }
    }

    // Build the dic file: 1 declared entry, a single word whose flag field is a
    // numeric alias index taken from fuzz bytes (out-of-range / negative is the
    // interesting case). If the carved word is empty, use a stable default.
    std::string dicWord = word.empty() ? std::string("word") : word;
    // sanitise control chars in the word so the dic line stays single-line
    for (size_t i = 0; i < dicWord.size(); ++i) {
        unsigned char c = (unsigned char)dicWord[i];
        if (c == '\n' || c == '\r' || c == '/' || c == '\t' || c == ' ' || c == 0)
            dicWord[i] = 'a';
    }

    // Alias index field: from fuzz bytes if available, else a negative default.
    std::string flagField;
    for (size_t i = 0; i < dicFlag.size(); ++i) {
        char c = dicFlag[i];
        if (c == '\n' || c == '\r')
            c = ' ';
        flagField += c;
    }
    if (flagField.empty())
        flagField = "-25";

    std::string dic;
    dic += "1\n";
    dic += dicWord;
    dic += '/';
    dic += flagField;
    dic += '\n';

    // Write the constructed container to temp files (matches reference harness
    // I/O model; Hunspell takes paths).
    {
        std::ofstream afff("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), (std::streamsize)aff.size());
    }
    {
        std::ofstream dicf("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), (std::streamsize)dic.size());
    }

    // Construct -> loads aff/dic, invoking parse_aliasf -> decode_flags along
    // the alias path, and add_word storing borrowed aliasf[] pointers.
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Drive the alias-tagged entries through lookup paths too, then let the
        // object destruct at scope exit -> ~HunspellImpl -> ~HashMgr ->
        // free_table, the double-free site.
        if (!dict.spell(dicWord))
            dict.suggest(dicWord);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
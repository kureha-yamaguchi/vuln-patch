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
#include <vector>

/*
 * H3: HashMgr::parse_aliasf() with an AF alias table whose declared count
 * disagrees with the actual number / validity of AF lines.
 *
 * Root cause: aliasf[] holds borrowed pointers that are later freed in
 * ~HashMgr; a count/line mismatch (or a line that fails to decode) leaves
 * stale / duplicate pointers that get double-freed, OR an entry whose astr
 * points into aliasf[] gets freed in free_table() and again in ~HashMgr.
 *
 * We fix the dialect header ("FLAG num\nAF <count>\n") so the fuzzer starts
 * inside the AF-alias code path, and let it own:
 *   - the declared AF count (carved from fuzz bytes, NOT clamped),
 *   - the raw AF line bytes,
 *   - the dictionary entries (which reference alias indices).
 *
 * NEW ROUTE vs. the accepted set: we additionally drive add_dic() to load a
 * second dictionary sharing the same AF-alias affix state, exercising the
 * multi-HashMgr container teardown in HunspellImpl::~HunspellImpl, and we
 * call the morphological / analysis entry points (analyze, stem, add) that
 * the accepted harnesses (spell/suggest/decode_flags/free_table) do not use.
 */

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), (std::streamsize)s.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve controlling fields explicitly.
    // byte 0: declared AF count (full range 0..255, do NOT clamp to "safe").
    // byte 1: number of AF lines we actually emit (likely != declared count).
    // byte 2: a word length for the spell/stem calls.
    unsigned declared_af = (unsigned)data[0];
    unsigned emit_af     = (unsigned)data[1];
    unsigned wordlen     = (unsigned)data[2];

    const uint8_t* payload = data + 3;
    size_t payload_size = size - 3;

    // Cap emitted lines so we stay fast; the fuzzer can still vary the mix.
    if (emit_af > 64) emit_af = 64;

    // Build the AFF file: force the FLAG num dialect and the AF alias table.
    std::string aff;
    aff += "FLAG num\n";
    {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "AF %u\n", declared_af);
        aff += buf;
    }

    // Emit AF alias lines carved from the payload. Deliberately allow
    // malformed / short / negative / out-of-range flag tokens so the
    // count-vs-contents assumption is violated.
    size_t pos = 0;
    for (unsigned i = 0; i < emit_af; ++i) {
        aff += "AF ";
        // Take a slice of payload bytes as the raw AF line content.
        // Stop the line at a newline byte so the fuzzer controls line breaks.
        bool wrote_any = false;
        while (pos < payload_size) {
            uint8_t c = payload[pos++];
            if (c == '\n')
                break;
            // Keep raw bytes; library must cope with garbage flag tokens.
            aff += (char)c;
            wrote_any = true;
        }
        if (!wrote_any) {
            // Occasionally emit an empty / numeric token to vary decode paths.
            aff += "1";
        }
        aff += '\n';
    }

    // Append any remaining payload as extra raw affix text (lets the fuzzer
    // smuggle in TRY / other AF / AM lines etc.).
    if (pos < payload_size) {
        aff.append((const char*)(payload + pos), payload_size - pos);
        aff += '\n';
    }

    // Build a dictionary whose entries reference alias indices via "/N".
    // These astr pointers may be borrowed from aliasf[] -> double-free sink.
    std::string dic;
    dic += "4\n";
    dic += "word/1\n";
    dic += "Word/2\n";          // capitalized -> may inject ONLYUPCASEFLAG
    dic += "test/3\n";
    dic += "abc/255\n";         // out-of-range alias index

    // A second dictionary file that also uses the alias table, to drive
    // add_dic() and the multi-HashMgr teardown.
    std::string dic2;
    dic2 += "2\n";
    dic2 += "foo/1\n";
    dic2 += "Bar/2\n";

    write_file("/tmp/h3_test.aff", aff);
    write_file("/tmp/h3_test.dic", dic);
    write_file("/tmp/h3_test2.dic", dic2);

    // A word to probe (carved from payload tail, bounded).
    std::string word;
    if (wordlen > payload_size) wordlen = (unsigned)payload_size;
    if (wordlen > 0)
        word.assign((const char*)payload, wordlen);
    else
        word = "Word";

    {
        Hunspell dict("/tmp/h3_test.aff", "/tmp/h3_test.dic");

        // Drive the loaded AF-alias state through multiple entry points the
        // accepted harnesses do not use, BEFORE teardown reaches ~HashMgr.
        // add_dic loads a second HashMgr sharing the same affix dialect.
        dict.add_dic("/tmp/h3_test2.dic");

        // Morphological / analysis APIs exercise astr-flag lookups.
        std::vector<std::string> analysis = dict.analyze(word);
        std::vector<std::string> stems    = dict.stem(word);
        if (!analysis.empty()) {
            // stem(vector) overload touches alias-derived structures again.
            std::vector<std::string> st2 = dict.stem(analysis);
            (void)st2;
        }

        // add() inserts a runtime word; add_with_affix ties it to an existing
        // entry whose astr may be borrowed from aliasf[].
        dict.add("Word");
        dict.add_with_affix("Wordling", "word");

        // Keep the original spell/suggest exercise too, then let the object
        // destruct -> HunspellImpl::~HunspellImpl -> HashMgr::~HashMgr ->
        // free_table()/free_flag(), the region under analysis.
        if (!dict.spell(word)) {
            std::vector<std::string> sugg = dict.suggest(word);
            (void)sugg;
        }
    } // destructor runs here

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
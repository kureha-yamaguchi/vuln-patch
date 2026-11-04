#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>
#include <hunspell/hunspell.hxx>

// H2: drive SuggestMgr::swapchar_utf -> testsug -> checkword -> compound_check
// via a UTF-8 dictionary. We keep the reference harness's byte-to-API mapping
// EXACTLY for the anchor (first byte = word length, remainder split into
// aff/dic halves), so the recorded PoC still reaches compound_check. Then we
// ALSO build a UTF-8-forced container from the same bytes and route suggest()
// through the utf8 branch (swapchar_utf), a path the PoC's non-utf8 run never
// exercised.

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

    // --- reference byte-to-API mapping (keep exact so PoC stays valid) ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affdata = data;
    const char* dicdata = data + affsize;

    // ---- ANCHOR: exact reference path (reproduces the known route) ----
    write_file("/tmp/test.aff", affdata, affsize);
    write_file("/tmp/test.dic", dicdata, dicsize);

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    } catch (...) {
        return 0;
    }

    // ---- EXPLORE: force a UTF-8 container to drive swapchar_utf ----
    // Build an aff that starts in UTF-8 mode with compound options enabled,
    // then splice the fuzzed aff bytes after it so the fuzzer can mutate the
    // compound/checkcompoundpattern fields. The .dic carries the fuzzed dic
    // bytes so dictionary stems come from the input.
    {
        std::string aff;
        aff += "SET UTF-8\n";
        aff += "TRY a- \n";
        aff += "COMPOUNDMIN 1\n";
        aff += "COMPOUNDFLAG A\n";
        aff += "ONLYMAXDIFF\n";
        aff += "MAXCPDSUGS 1000\n";
        aff += "CHECKCOMPOUNDPATTERN 1\n";
        aff += "CHECKCOMPOUNDPATTERN a b\n";
        // splice fuzzed aff bytes (may add more rules the fuzzer controls)
        aff.append(affdata, affsize);

        std::string dic;
        // minimal dictionary header with a couple of compound-flagged stems,
        // then the fuzzed dic bytes appended so stems come from input too.
        dic += "4\n";
        dic += "a/A\n";
        dic += "b/A\n";
        dic += "ab/A\n";
        dic += "abc/A\n";
        dic.append(dicdata, dicsize);

        write_file("/tmp/test_u.aff", aff.data(), aff.size());
        write_file("/tmp/test_u.dic", dic.data(), dic.size());

        try {
            Hunspell udict("/tmp/test_u.aff", "/tmp/test_u.dic");

            // Feed the fuzzed word through the utf8 suggest path. If the word
            // is not valid UTF-8, suggest's u8_u16 returns -1 and bails; the
            // fuzzer will learn to shape valid-ish UTF-8 words. swapchar_utf
            // builds copy-candidates and routes them into checkword ->
            // compound_check under the utf8 branch.
            if (!udict.spell(word))
                udict.suggest(word);

            // Also try a short/degenerate word carved from the fuzz bytes:
            // short candidates are exactly what pushes cmax near the length
            // boundary in compound_check under CHECKCOMPOUNDPATTERN.
            if (wordlen >= 2) {
                std::string w2(word.begin(), word.begin() + (wordlen / 2));
                if (!w2.empty()) {
                    if (!udict.spell(w2))
                        udict.suggest(w2);
                }
            }

            // A two-char word reliably enters swapchar (size >= 2) and the
            // double-swap branch for short words, maximizing swapchar_utf
            // candidate generation into compound_check.
            if (wordlen >= 1) {
                std::string w3 = word.substr(0, 1) + word.substr(0, 1);
                if (!udict.spell(w3))
                    udict.suggest(w3);
            }
        } catch (...) {
            return 0;
        }
    }

    return 0;
}
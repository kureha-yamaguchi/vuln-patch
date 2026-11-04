#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// H3: HashMgr::parse_aliasf() — AF table with count/line mismatch.
// New route: build the AF dialect container in-harness, drive the fuzzed
// AF-table bytes through the primary Hunspell(aff,dic) load, THEN load a
// SECOND dictionary with add_dic() so two HashMgr objects carrying aliasf[]
// state coexist in HunspellImpl::m_HMgrs and are both torn down. add_dic is
// a public entry point that reaches a second parse_aliasf/free_table path.
// Oracle: loading the same dictionary twice must give the same spell verdict.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), static_cast<std::streamsize>(s.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve a probe word length from the first byte (keep the PoC mapping:
    // the reference harness uses data[0] as a word length over the remainder).
    size_t wordlen = data[0];
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        wordlen = rem;
    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // The second byte controls the flag dialect so the fuzzer can steer
    // decode_flags/parse_aliasf through FLAG num / long / UTF-8 / default.
    uint8_t dialect = 0;
    if (rem >= 1) { dialect = *p; ++p; --rem; }

    // Remaining bytes are the raw AF-table body. We splice them straight into
    // the aff file after a fixed header that selects the alias dialect, so the
    // fuzzer starts inside the AF path instead of discovering it. The fuzzer
    // owns the declared AF count and the actual AF line bytes (count/line
    // mismatch is exactly the H3 controlled field).
    std::string af_body(reinterpret_cast<const char*>(p), rem);

    std::string aff;
    switch (dialect & 0x03) {
        case 0: aff = "FLAG num\n"; break;
        case 1: aff = "FLAG long\n"; break;
        case 2: aff = "FLAG UTF-8\nSET UTF-8\n"; break;
        default: aff = ""; break; // default single-byte flags
    }
    // Append the fuzzed AF table body verbatim. The PoC's "AF 4\nAF ...\n"
    // lives here, so the recorded seed still lands in parse_aliasf, but the
    // declared count and line contents are fully under fuzzer control.
    aff += af_body;
    if (aff.empty() || aff.back() != '\n')
        aff += '\n';

    // Minimal dic: one word referencing alias index 1 (the PoC's "/1" form),
    // forcing add_word to store an aliasf[]-derived astr pointer.
    std::string dic = "1\nword/1\n";

    write_file("/tmp/h3.aff", aff);
    write_file("/tmp/h3.dic", dic);

    // Primary load through the public constructor (anchor path into parse_aliasf,
    // decode_flags, add_word, and ultimately ~HashMgr/free_table on teardown).
    Hunspell dict("/tmp/h3.aff", "/tmp/h3.dic");

    bool spell1 = dict.spell(word);

    // NEW ROUTE: add a SECOND dictionary via add_dic. This constructs a second
    // HashMgr that re-runs parse_aliasf/decode_flags on the same AF bytes and
    // adds it to HunspellImpl::m_HMgrs, so destruction walks two independent
    // aliasf[] owners. No accepted harness drives add_dic as the follow-up load
    // over the same fuzzed AF table.
    int rc = dict.add_dic("/tmp/h3.dic");

    if (rc == 0) {
        // Oracle: the same probe word checked after loading an identical second
        // dictionary must not flip from "correct" to "misspelled" purely due to
        // the extra load. Any correct implementation keeps a word that was in
        // the base dict recognised after merging the same dict again.
        bool spell2 = dict.spell(word);
        if (spell1 && !spell2) {
            fprintf(stderr,
                "[oracle:add_dic_idempotence] word accepted before second "
                "load of identical dic but rejected after\n");
            std::abort();
        }
    }

    // Exercise the other evaluation modes over the merged state so the fuzzer
    // can explore beyond the anchor on the fixed build.
    if (!spell1) {
        dict.suggest(word);
    }
    dict.analyze(word);
    dict.stem(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
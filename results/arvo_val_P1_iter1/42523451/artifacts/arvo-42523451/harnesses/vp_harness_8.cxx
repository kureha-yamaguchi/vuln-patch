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

/*
 * Root-cause probe for the HashMgr::~HashMgr() double-free.
 *
 * Observed crash: parse_aliasf() -> decode_flags() fails mid-parse while the
 * AF (alias-flag) table is being built. The failure path bubbles up and the
 * Hunspell object is destroyed; ~HashMgr() -> free_table() then frees a flag
 * array that an earlier partial/duplicate decode had already registered or
 * already freed, so the destructor double-frees.
 *
 * The root cause is the AF alias table: malformed "AF <count>" headers whose
 * declared count disagrees with the number of following "AF ..." lines, flag
 * strings containing bytes that decode_flags() rejects, and negative/garbage
 * alias counts leave the aliasf[] / tableptr[] ownership in an inconsistent
 * state that only blows up at destruction time.
 *
 * Reference-harness byte mapping is preserved exactly so the recorded PoC is a
 * valid seed: byte0 = word length, then word, then remainder split into
 * aff/dic halves. We EXPLORE before anchoring: we first construct a second
 * Hunspell from the same aff/dic to exercise an independent build+teardown of
 * the HashMgr AF table (a distinct destructor path / re-entrant construction),
 * drive query entry points, and only then let the primary object's lifetime
 * end -- reaching ~HashMgr via the public destructor.
 */

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u_data, size_t size) {
    const char* data = reinterpret_cast<const char*>(u_data);

    if (size < 1)
        return 0;

    // Preserve the reference harness's bytes-to-API mapping exactly.
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // ----- EXPLORE BEFORE ANCHOR -----
    // Build an independent Hunspell from the SAME malformed aff/dic. This
    // exercises a second, fully independent construction + destruction of the
    // HashMgr AF alias table. If the AF parse leaves the alias/flag ownership
    // inconsistent, this scoped object's destructor reaches ~HashMgr ->
    // free_table() -> free_flag() along its own path, independent of the
    // primary object below. A deterministic difference between two identical
    // builds would also be an oracle violation.
    {
        Hunspell probe("/tmp/test.aff", "/tmp/test.dic");

        // Drive query/transform entry points so the parsed AF state is
        // actually consulted (not merely parsed and dropped).
        int enc_len = 0;
        const char* enc = probe.get_dic_encoding();
        if (enc)
            enc_len = static_cast<int>(std::strlen(enc));

        // Touch the alias-aware spell/analysis machinery.
        bool s1 = probe.spell(word);
        if (!s1) {
            probe.suggest(word);
            probe.analyze(word);
            probe.stem(word);
        }

        // Metamorphic/consistency oracle: spell() must be deterministic for
        // the same object and same word. Any correct implementation agrees
        // with itself on repeated calls that make no mutation in between.
        bool s2 = probe.spell(word);
        if (s1 != s2) {
            fprintf(stderr,
                    "[oracle:spell-nondeterministic] spell() disagreed with "
                    "itself on identical input (enc_len=%d)\n", enc_len);
            std::abort();
        }
        // probe's destructor runs here -> ~HunspellImpl -> ~HashMgr
    }

    // ----- ANCHOR -----
    // Primary object: reproduce the reference harness's driving, then let its
    // destructor reach ~HashMgr along the public teardown path.
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        if (!dict.spell(word))
            dict.suggest(word);

        // dict's destructor runs here -> Hunspell::~Hunspell ->
        // HunspellImpl::~HunspellImpl -> HashMgr::~HashMgr -> free_table()
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
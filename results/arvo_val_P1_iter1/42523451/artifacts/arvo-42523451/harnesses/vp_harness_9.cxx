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

// Helpers to write the three files the way the reference harness does.
static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* idata, size_t isize) {
    // Keep the reference harness's bytes-to-API mapping EXACTLY so the recorded
    // PoC remains a valid seed: first byte = word length, then word, then the
    // remainder split in half into aff / dic.
    const char* data = reinterpret_cast<const char*>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    // Materialise the same three files.
    // (keep .word for parity with the reference harness; harmless)
    write_file("/tmp/test.word", word.data(), word.size());
    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // -------------------------------------------------------------------------
    // EXPLORE BEFORE ANCHOR.
    //
    // The root cause lives in the HashMgr/HunspellImpl teardown: parse_aliasf ->
    // decode_flags leaves the alias flag tables (and the hash table they feed)
    // in a state the destructor frees inconsistently. To probe SIBLING paths we
    // build a first dictionary object and drive several *different* public query
    // entry points through the same parsed aff/dic state (not just spell/suggest
    // as the reference harness does). These calls walk the aliasf-backed flag
    // machinery that the destructor later frees, exercising the region along a
    // path to teardown that differs from the reference harness.
    // -------------------------------------------------------------------------
    {
        Hunspell probe("/tmp/test.aff", "/tmp/test.dic");

        // Query the encoding / flags metadata parsed from the aff file.
        const char* enc = probe.get_dic_encoding();
        (void)enc;
        int wc = probe.get_wordchars_utf16(nullptr);
        (void)wc;

        // Drive morphological / analysis entry points: these consume the same
        // alias-flag tables (aliasm/aliasf) built by parse_aliasf/parse_aliasm.
        std::vector<std::string> res;
        res = probe.analyze(word);
        res.clear();
        res = probe.stem(word);
        res.clear();

        // Suffix / suggestion family — different internal flag traversal.
        res = probe.suffix_suggest(word);
        res.clear();
        res = probe.suggest(word);
        res.clear();

        // Also exercise with a trivially mutated query string so the aliasf
        // decode path is hit for more than one token.
        if (!word.empty()) {
            std::string w2 = word + word;
            if (!probe.spell(w2))
                probe.suggest(w2);
            probe.analyze(w2);
        }

        // ORACLE: destructor idempotence / consistency of parsed metadata.
        //
        // A correct implementation must report a stable encoding string for a
        // given parsed aff file. get_dic_encoding() must never return NULL for a
        // successfully-constructed object (it defaults to "ISO8859-1"); if the
        // alias/flag parsing corrupted the HashMgr enough that the accessor
        // yields a NULL pointer, that is an invariant violation no sanitizer
        // flags, and it is the same corrupted-table root cause that drives the
        // teardown double-free.
        const char* enc2 = probe.get_dic_encoding();
        if (enc2 == nullptr) {
            fprintf(stderr,
                    "[oracle:enc-null] get_dic_encoding() returned NULL on a "
                    "constructed Hunspell object\n");
            std::abort();
        }
        if (enc != nullptr && enc2 != nullptr && std::strcmp(enc, enc2) != 0) {
            fprintf(stderr,
                    "[oracle:enc-unstable] get_dic_encoding() changed across "
                    "queries: '%s' vs '%s'\n", enc, enc2);
            std::abort();
        }

        // `probe` is destroyed here -> HunspellImpl::~HunspellImpl ->
        // HashMgr::~HashMgr -> free_table(). This is a SIBLING teardown path:
        // it reaches the crash frame after the morphological/suggest entry
        // points above rather than after the reference harness's bare
        // spell()/suggest() pair.
    }

    // -------------------------------------------------------------------------
    // ANCHOR: reconstruct from the same files and drive the reference call.
    //
    // A second independent construction on the identical corrupted aff/dic
    // re-parses parse_aliasf -> decode_flags, builds a fresh (possibly
    // inconsistent) alias table, and tears it down again. If the first teardown
    // somehow survived but left process-global state (free_utf_tbl's shared
    // UTF tables), the second object's destruction exercises free_utf_tbl along
    // a repeated-use path.
    // -------------------------------------------------------------------------
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
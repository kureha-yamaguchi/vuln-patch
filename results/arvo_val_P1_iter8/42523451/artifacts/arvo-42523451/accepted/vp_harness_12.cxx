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

// H8: HunspellImpl::~HunspellImpl() multi-dictionary (add_dic) path, FLAG num.
//
// Anchor: keep the reference harness's bytes->files mapping (first byte = word
// length, remainder split in half into aff/dic) so the recorded PoC remains a
// valid seed and still carves a malformed AF table into the primary .aff.
//
// Explore: build a SECOND aff/dic pair that re-uses the same (fuzzer-owned)
// malformed AF table bytes and register it through add_dic(), so the resulting
// HunspellImpl owns multiple HashMgrs in m_HMgrs. On destruction the
// HunspellImpl::~HunspellImpl() loop deletes each HashMgr, running the
// aliasf/aliasm single-ownership teardown once per manager -- a path the
// single-dictionary reference harness never takes.

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (len)
        f.write(buf, static_cast<std::streamsize>(len));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // first byte = word length (same mapping as the reference harness)
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, static_cast<size_t>(wordlen));
    data += wordlen;
    size -= wordlen;

    // split remainder into aff / dic halves (same as reference harness)
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    // Primary pair -- carries the (possibly malformed) AF table verbatim.
    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // Second pair -- re-uses the SAME malformed AF table bytes so a second
    // HashMgr parses the same aliasf/aliasm shape. The .dic for the second
    // manager is minimal but valid-shaped so add_dic actually installs a
    // manager instead of bailing early.
    write_file("/tmp/test2.aff", affbuf, affsize);
    {
        // minimal dic: one word count line + one word, appended after the
        // fuzzed dic content so mutations still reach the parser.
        std::string dic2;
        dic2.reserve(dicsize + 16);
        dic2.append(dicbuf, dicsize);
        dic2.append("\n1\nword\n");
        write_file("/tmp/test2.dic", dic2.data(), dic2.size());
    }

    try {
        // Constructing Hunspell runs the primary HashMgr parse (parse_aliasf /
        // decode_flags on the malformed AF table). This is the originating
        // allocation site for the doubly-owned buffer.
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // NEW ROUTE: register a second dictionary through add_dic(). This pushes
        // a second HashMgr into m_HMgrs, parsing the same malformed AF table a
        // second time. On teardown HunspellImpl::~HunspellImpl() iterates and
        // deletes BOTH managers.
        dict.add_dic("/tmp/test2.aff", "/tmp/test2.dic");

        // Drive both managers with real work before teardown so, on a fixed
        // build, the fuzzer explores from a live multi-dictionary state.
        if (!dict.spell(word)) {
            dict.suggest(word);
            dict.analyze(word);
            dict.stem(word);
        }

        // Also drive a second word carved from the dic bytes so the per-manager
        // lookup paths that may reference aliasf buffers are exercised.
        if (dicsize > 0) {
            std::string w2(dicbuf, dicsize < 16 ? dicsize : 16);
            dict.spell(w2);
        }

        // Falling off the end runs Hunspell::~Hunspell() ->
        // HunspellImpl::~HunspellImpl() -> delete each HashMgr -> ~HashMgr().
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <string>

// Most direct route into HashMgr::~HashMgr() via Hunspell destructor.
//
// Root cause: HashMgr::parse_aliasf() -> decode_flags() can delete/overwrite
// alias flag storage while the .aff is still being parsed; the HashMgr
// destructor then runs free_table()/free alias arrays again, double-freeing
// memory that was already released during parse.  The crash is reached purely
// by constructing a Hunspell over a crafted .aff (+ .dic) and then destroying
// it.  So the main lever is the .aff bytes feeding the AF/alias parser; we keep
// the reference harness's bytes->files mapping as the anchor and then diverge
// by stressing construction/teardown along several paths.

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (len)
        f.write(buf, static_cast<std::streamsize>(len));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    const char* d = reinterpret_cast<const char*>(data);

    // Keep the reference harness mapping so the recorded PoC remains a valid seed.
    int wordlen = static_cast<unsigned char>(d[0]);
    ++d;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(d, wordlen);
    d += wordlen;
    size -= wordlen;

    // Split remainder into .aff and .dic exactly like the reference harness.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", d, affsize);
    write_file("/tmp/test.dic", d + affsize, dicsize);

    // Path 1: construct and immediately destruct (heap-scoped so the
    // destructor chain Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl ->
    // HashMgr::~HashMgr -> free_table() runs deterministically here).
    {
        Hunspell* dict = new Hunspell("/tmp/test.aff", "/tmp/test.dic");

        // Touch the parsed state a little before teardown, to vary the path
        // into the destructor (some code lazily finalises alias tables).
        if (!dict->spell(word))
            dict->suggest(word);

        // Explicit destruction -> drives the crash-frame region directly.
        delete dict;
    }

    // Path 2: re-parse the same crafted .aff/.dic a second time.  Re-entrant
    // construction/teardown exercises alias-flag parsing again from a fresh
    // HashMgr, catching double-free siblings that only manifest when the
    // same malformed AF/alias data is decoded on a second, independent object.
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        std::string probe = word.empty() ? std::string("a") : word;
        dict2.analyze(probe);
        dict2.stem(probe);
        // dict2 destructor runs here at scope exit -> destructor region again.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
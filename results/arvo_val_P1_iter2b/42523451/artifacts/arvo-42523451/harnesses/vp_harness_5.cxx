#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>

// Write a buffer to a path, truncating.
static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    // Keep the reference harness's bytes->API mapping for the anchor:
    // first byte = word length, then the word, then split the remainder
    // into aff / dic. This keeps the recorded PoC a valid seed.
    int wordlen = (unsigned char)p[0];
    ++p;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbuf = p;
    const char* dicbuf = p + affsize;

    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // Primary dictionary load: this is the anchor path. Parsing the AF
    // alias section here drives decode_flags/parse_aliasf exactly as the
    // reference harness does, so the recorded PoC still reproduces.
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: feed the *same* aff/dic bytes into a SECOND HashMgr via the
    // public add_dic() entry point, which no accepted harness exercises here.
    // This constructs an additional HashMgr in HunspellImpl::m_HMgrs, parses a
    // second AF alias section through decode_flags/parse_aliasf on a distinct
    // HashMgr object, and that object is destroyed later in the m_HMgrs
    // destructor loop of ~HunspellImpl -- a different ownership/teardown path
    // into HashMgr::~HashMgr() / free_table() than the primary dictionary.
    //
    // Reuse the same files so the second HashMgr parses the same malformed
    // alias input the PoC shaped, driving the free_flag / aliasf teardown on
    // an independent instance.
    dict.add_dic("/tmp/test.aff");
    dict.add_dic("/tmp/test.dic");

    // Exercise the loaded state a little across the (possibly multiple)
    // HashMgrs before teardown, so the fixed build explores further.
    if (!dict.spell(word)) {
        dict.suggest(word);
        dict.analyze(word);
        dict.stem(word);
    }

    // get_dic_encoding touches state established during alias/flag parsing.
    (void)dict.get_dic_encoding();

    // Destructor chain Hunspell -> HunspellImpl -> (multiple) HashMgr runs at
    // end of scope, walking m_HMgrs and freeing each HashMgr's tables/aliases.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
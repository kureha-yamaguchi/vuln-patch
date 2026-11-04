#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

// Carve layout (same bytes->files mapping as the reference harness):
//   byte 0        : word length
//   word bytes    : the test word
//   remainder     : split in half -> .aff and .dic
//
// NEW ROUTE: construct Hunspell via the 3-argument (key) constructor, a
// distinct public entry point no accepted harness uses. This still parses
// the fuzzed aff/dic (decode_flags / parse_aliasf / load_tables) and runs
// ~HashMgr -> free_table at teardown, but reaches it along the key-aware
// construction path. We then exercise public entry points not in the
// covered set: get_wordchars() and input_conv(), plus a spell() idempotence
// oracle, before the anchored destruction.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    {
        std::ofstream aff("/tmp/test_h4.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
    }
    {
        std::ofstream dic("/tmp/test_h4.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
    }

    // Derive a fuzzer-controlled key string from the word bytes so the
    // key-aware construction path varies under mutation. An empty key is
    // still a valid distinct entry point.
    std::string key(word);

    // NEW ROUTE: 3-argument constructor (affpath, dpath, key).
    Hunspell dict("/tmp/test_h4.aff", "/tmp/test_h4.dic", key.c_str());

    // Public entry points NOT in the covered set, driven over the same
    // fuzzed state before the anchored teardown.
    const char* wc = dict.get_wordchars();
    (void)wc;

    // input_conv exercises the ICONV table over the fuzzed word.
    {
        std::string converted;
        dict.input_conv(word, converted);
        // feed the converted form back through spell as extra coverage
        (void)dict.spell(converted);
    }

    // Metamorphic oracle: spell() must be a pure query with no side effects
    // on the dictionary, so repeated identical queries must agree. Any
    // correct implementation returns the same verdict twice in a row.
    bool a = dict.spell(word);
    bool b = dict.spell(word);
    if (a != b) {
        fprintf(stderr, "[oracle:spell-idempotence] spell(word) changed between "
                        "identical consecutive calls\n");
        std::abort();
    }

    if (!a)
        dict.suggest(word);

    // Destruction here drives Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl
    // -> HashMgr::~HashMgr -> free_table (the root-cause region), reached via
    // the key-aware construction route.
    return 0;
}
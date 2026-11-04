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

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, (std::streamsize)len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    // Keep the reference harness's byte-to-API mapping so the recorded PoC
    // remains a valid seed: first byte = word length, then word, then the
    // remainder split in half into aff/dic.
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, (size_t)wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // Primary construction: parses the aff file, building the aliasf alias
    // table via parse_aliasf -> decode_flags. This is the anchor path whose
    // teardown (~HashMgr) frees that table.
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- NEW ROUTE: drive the same parsed state through public entry points
    //     the covered harnesses do not call, BEFORE destruction runs. ---

    // add_dic: load the SAME dic as an extra dictionary, which appends a second
    // HashMgr to HunspellImpl::m_HMgrs. Both HashMgr instances get destroyed in
    // ~HunspellImpl, exercising the touched teardown via a different ownership
    // path (multiple HashMgr destructors, extra alias tables).
    dict.add_dic("/tmp/test.dic");

    // get_dic_encoding / get_wordchars_utf16: cheap public queries that walk the
    // parsed hashmgr state without re-parsing.
    const char* enc = dict.get_dic_encoding();
    (void)enc;
    int wclen = 0;
    const w_char* wc = dict.get_wordchars_utf16(&wclen);
    (void)wc;
    (void)wclen;

    // Exercise stem/analyze on the fuzzed word: different lookup paths into the
    // same HashMgr/alias state than spell/suggest.
    if (!word.empty()) {
        std::vector<std::string> res;
        res = dict.stem(word);
        res = dict.analyze(word);
        res = dict.generate(word, word);
    }

    // Finally the generic spell/suggest path, so mutation that only exercises
    // the classic route still progresses before teardown.
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    // Destruction of `dict` here runs Hunspell::~Hunspell ->
    // HunspellImpl::~HunspellImpl -> HashMgr::~HashMgr for each HashMgr,
    // the anchored teardown region.
    return 0;
}
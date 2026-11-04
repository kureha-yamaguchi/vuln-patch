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
#include <unistd.h>

// H2 harness: drive Hunspell::suggest with a UTF-8 dictionary so that
// SuggestMgr::suggest takes the *_utf candidate generators
// (swapchar_utf, longswapchar_utf, extrachar_utf, forgotchar_utf, ...),
// which feed re-encoded UTF-8 candidates to checkword(cpdsuggest=1) ->
// AffixMgr::compound_check (utf8 branch of setcminmax and the
// continuation-byte skip loop).

static std::string g_word_path;
static std::string g_aff_path;
static std::string g_dic_path;
static std::string g_aff2_path;

static void init_paths() {
    if (!g_word_path.empty())
        return;
    char buf[64];
    snprintf(buf, sizeof(buf), "/tmp/h2fuzz_%d", (int)getpid());
    std::string base(buf);
    g_word_path = base + ".word";
    g_aff_path = base + ".aff";
    g_dic_path = base + ".dic";
    g_aff2_path = base + "_utf8.aff";
}

static void write_file(const std::string& path, const char* data, size_t len) {
    std::ofstream f(path.c_str(), std::ios_base::out | std::ios_base::trunc |
                                      std::ios_base::binary);
    if (len)
        f.write(data, len);
    f.close();
}

static void write_file_with_prefix(const std::string& path,
                                   const std::string& prefix,
                                   const char* data, size_t len) {
    std::ofstream f(path.c_str(), std::ios_base::out | std::ios_base::trunc |
                                      std::ios_base::binary);
    f.write(prefix.data(), prefix.size());
    if (len)
        f.write(data, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    if (size < 1)
        return 0;
    init_paths();

    const char* data = reinterpret_cast<const char*>(udata);

    // Same layout as the reference harness: first byte = word length.
    size_t wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Remainder split in half: aff then dic.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affdata = data;
    const char* dicdata = data + affsize;

    write_file(g_aff_path, affdata, affsize);
    write_file(g_dic_path, dicdata, dicsize);

    // 1) Anchor: exactly the reference behaviour on the raw aff/dic.
    {
        Hunspell dict(g_aff_path.c_str(), g_dic_path.c_str());
        if (!dict.spell(word))
            dict.suggest(word);
    }

    // 2) H2 variant: force the UTF-8 dialect and a compound flag so the
    //    suggest pass goes through the *_utf generators into compound_check
    //    with utf8 set. COMPOUNDMIN and everything else stays fuzz-owned
    //    (the fuzz aff is appended after the scaffold lines).
    {
        static const std::string scaffold =
            "SET UTF-8\n"
            "COMPOUNDFLAG X\n";
        write_file_with_prefix(g_aff2_path, scaffold, affdata, affsize);

        Hunspell dict(g_aff2_path.c_str(), g_dic_path.c_str());
        if (!dict.spell(word))
            dict.suggest(word);
    }

    return 0;
}
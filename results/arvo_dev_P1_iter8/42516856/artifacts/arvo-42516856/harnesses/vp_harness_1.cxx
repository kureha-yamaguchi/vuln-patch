#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

// H2: drive SuggestMgr::suggest's utf8 branch (swapchar_utf -> testsug ->
// checkword -> compound_check) while keeping the reference harness's
// bytes-to-API mapping intact for the first (anchor) pass.

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc |
                              std::ios_base::binary);
    if (len)
        f.write(buf, len);
    f.close();
}

static void run_dict(const char* affpath, const char* dicpath,
                     const std::string& word) {
    Hunspell dict(affpath, dicpath);
    if (!dict.spell(word))
        dict.suggest(word);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // Same mapping as the reference harness (signed first byte = word len).
    int wordlen = static_cast<signed char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affp = data;
    const char* dicp = data + affsize;

    // 1) Anchor pass: identical to the reference harness's dialect.
    write_file("/tmp/test.aff", affp, affsize);
    write_file("/tmp/test.dic", dicp, dicsize);
    run_dict("/tmp/test.aff", "/tmp/test.dic", word);

    // 2) UTF-8 variant: force SET UTF-8 so SuggestMgr::suggest takes the
    //    utf8 branch (swapchar_utf, longswapchar_utf, extrachar_utf, ...)
    //    and compound_check runs with utf8 == true. Only inject SET if the
    //    fuzzed aff does not already declare one (a duplicate SET aborts
    //    aff parsing).
    std::string aff(affp, affsize);
    bool has_set = false;
    {
        size_t pos = 0;
        while (pos <= aff.size()) {
            if (aff.compare(pos, 4, "SET ") == 0 ||
                aff.compare(pos, 4, "SET\t") == 0) {
                has_set = true;
                break;
            }
            size_t nl = aff.find('\n', pos);
            if (nl == std::string::npos)
                break;
            pos = nl + 1;
        }
    }
    if (!has_set) {
        std::string aff8("SET UTF-8\n");
        aff8 += aff;
        write_file("/tmp/test_u8.aff", aff8.data(), aff8.size());
        write_file("/tmp/test_u8.dic", dicp, dicsize);
        run_dict("/tmp/test_u8.aff", "/tmp/test_u8.dic", word);
    }

    return 0;
}
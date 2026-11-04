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

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (len)
        f.write(buf, len);
    f.close();
}

// Anchor: identical byte mapping to the project's reference harness.
static void run_anchor(const char* data, size_t size) {
    if (size < 1)
        return;
    int wordlen = (signed char)data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return;

    write_file("/tmp/test.word", data, wordlen);
    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);
    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    } catch (...) {
    }
}

// Variant H2: force the FLAG num dialect and splice fuzz bytes into the
// AF count and AF flag fields so decode_flags' num branch sees arbitrary
// (negative, overflowing, non-digit, 0xff) values.
static void run_flag_num_variant(const uint8_t* data, size_t size) {
    if (size < 3)
        return;
    // AF count: full signed 16-bit range, not clamped.
    int16_t count = (int16_t)((uint16_t)data[0] | ((uint16_t)data[1] << 8));
    uint8_t mode = data[2];
    data += 3;
    size -= 3;

    std::string aff;
    aff += "FLAG num\n";
    aff += "AF ";
    aff += std::to_string((int)count);
    aff += "\n";

    // Split remaining payload into AF lines on '\n'; the fuzzer owns the
    // numeric flag strings verbatim.
    size_t nlines = 0;
    size_t start = 0;
    for (size_t i = 0; i <= size && nlines < 64; ++i) {
        if (i == size || data[i] == '\n') {
            aff += "AF ";
            aff.append((const char*)data + start, i - start);
            aff += "\n";
            ++nlines;
            start = i + 1;
        }
    }
    // Optionally add a duplicate AF header mid-stream to probe re-parse.
    if (mode & 1) {
        aff += "AF 1\nAF ";
        aff.append((const char*)data, size < 16 ? size : 16);
        aff += "\n";
    }
    if (mode & 2)
        aff += "SFX 1 Y 1\nSFX 1 0 s .\n";

    std::string dic = "3\nfoo/1\nbar/2\nbaz/";
    dic += std::to_string((int)(mode >> 2));
    dic += "\n";

    write_file("/tmp/h2_num.aff", aff.data(), aff.size());
    write_file("/tmp/h2_num.dic", dic.data(), dic.size());

    try {
        Hunspell* dict = new Hunspell("/tmp/h2_num.aff", "/tmp/h2_num.dic");
        try {
            if (!dict->spell(std::string("foo")))
                dict->suggest(std::string("foo"));
            dict->spell(std::string("bars"));
        } catch (...) {
        }
        delete dict;  // drives ~Hunspell -> ~HunspellImpl -> ~HashMgr
    } catch (...) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;
    run_anchor((const char*)data, size);
    run_flag_num_variant(data, size);
    return 0;
}
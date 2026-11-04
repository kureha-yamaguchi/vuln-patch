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

// H2: UTF-8 dialect (SET UTF-8 + COMPOUNDFLAG) so that SuggestMgr::swapchar_utf
// and the other *_utf generators feed candidates into compound_check with the
// utf8 continuation-skip loop active. A second dictionary is attached through
// Hunspell::add_dic (a route no other harness takes) carrying stems that split
// the fuzzed word, so first/second-word lookups in compound_check succeed.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), (std::streamsize)s.size());
    f.close();
}

static bool starts_with(const std::string& l, const char* p) {
    size_t n = strlen(p);
    return l.size() >= n && l.compare(0, n, p) == 0;
}

// Split a UTF-8 string into code-point byte sequences (lenient).
static std::vector<std::string> utf8_chars(const std::string& s) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < s.size()) {
        size_t j = i + 1;
        while (j < s.size() && (((unsigned char)s[j]) & 0xc0) == 0x80)
            ++j;
        out.push_back(s.substr(i, j - i));
        i = j;
    }
    return out;
}

static bool clean_token(const std::string& s) {
    if (s.empty())
        return false;
    for (char c : s) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '/' || c == '\0')
            return false;
    }
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as the reference harness: first byte is word length
    int wordlen = (signed char)data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::string fuzz_aff(data, affsize);
    size_t dicsize = size - affsize;
    std::string fuzz_dic(data + affsize, dicsize);

    // ---------------- H2 route: UTF-8 compound dialect ----------------
    {
        // Controlling field: COMPOUNDMIN from the final input byte (full signed range).
        int cpdmin = size ? (int)(signed char)data[size - 1] : 1;

        std::vector<std::string> chars = utf8_chars(word);

        // CHECKCOMPOUNDPATTERN with a replacement that grows len past word.size()
        std::string pattern_line;
        if (chars.size() >= 2 && clean_token(chars[0]) && clean_token(chars[1])) {
            std::string repl = chars[0] + chars[1] + chars[0];
            pattern_line = "CHECKCOMPOUNDPATTERN 1\nCHECKCOMPOUNDPATTERN " + chars[0] +
                           " " + chars[1] + " " + repl + "\n";
        }

        std::string aff = "SET UTF-8\nCOMPOUNDFLAG X\n";
        aff += "COMPOUNDMIN " + std::to_string(cpdmin) + "\n";
        aff += pattern_line;
        // Append fuzz aff lines, dropping ones that would cause duplicate-definition failures.
        size_t pos = 0;
        while (pos <= fuzz_aff.size()) {
            size_t nl = fuzz_aff.find('\n', pos);
            std::string line = fuzz_aff.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
            bool drop = starts_with(line, "SET") || starts_with(line, "COMPOUNDFLAG") ||
                        starts_with(line, "COMPOUNDMIN") || starts_with(line, "FLAG") ||
                        (!pattern_line.empty() && starts_with(line, "CHECKCOMPOUNDPATTERN"));
            if (!drop) {
                aff += line;
                aff += "\n";
            }
            if (nl == std::string::npos)
                break;
            pos = nl + 1;
        }

        // Extra dictionary loaded via add_dic: stems splitting the word, flagged X.
        std::string extra;
        std::vector<std::string> stems;
        if (chars.size() >= 2) {
            size_t mid = chars.size() / 2;
            std::string a, b;
            for (size_t k = 0; k < mid; ++k) a += chars[k];
            for (size_t k = mid; k < chars.size(); ++k) b += chars[k];
            if (clean_token(a)) stems.push_back(a);
            if (clean_token(b)) stems.push_back(b);
            if (clean_token(chars[0])) stems.push_back(chars[0]);
            if (clean_token(chars[1])) stems.push_back(chars[1]);
            std::string rest;
            for (size_t k = 1; k < chars.size(); ++k) rest += chars[k];
            if (clean_token(rest)) stems.push_back(rest);
        }
        extra = std::to_string(stems.size() ? stems.size() : 1) + "\n";
        for (const std::string& s : stems)
            extra += s + "/X\n";
        if (stems.empty())
            extra += "x/X\n";

        write_file("/tmp/h2utf.aff", aff);
        write_file("/tmp/h2utf.dic", fuzz_dic);
        write_file("/tmp/h2utf_extra.dic", extra);

        Hunspell udict("/tmp/h2utf.aff", "/tmp/h2utf.dic");
        udict.add_dic("/tmp/h2utf_extra.dic");

        if (!udict.spell(word))
            udict.suggest(word);
    }

    // ---------------- Anchor: reference harness behaviour ----------------
    write_file("/tmp/test.word", word);
    write_file("/tmp/test.aff", fuzz_aff);
    write_file("/tmp/test.dic", fuzz_dic);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
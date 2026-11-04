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

// H2: UTF-8 dialect (SET UTF-8 + COMPOUNDFLAG) driving swapchar_utf and the
// other *_utf generators into AffixMgr::compound_check with cpdsuggest=1,
// plus the dictionary mutation route (Hunspell::remove) that re-runs
// suggestion with forbidden-flagged stems.  The anchor (reference mapping)
// runs last.

static void write_file(const char* path, const char* p, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(p, n);
    f.close();
}

// make a token safe for a whitespace-separated aff/dic line
static std::string sanitize(const std::string& s) {
    std::string r(s);
    for (size_t i = 0; i < r.size(); ++i) {
        unsigned char c = (unsigned char)r[i];
        if (c <= ' ' || c == '/' || c == 0x7f)
            r[i] = 'X';
    }
    return r;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // same mapping as reference harness: first byte = word length
    size_t wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if (wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affp = data;
    const char* dicp = data + affsize;

    // Fuzz-controlled knobs taken (read-only) from the tail of the input,
    // so the byte mapping of the main input is untouched.
    unsigned cpdmin = size ? (unsigned char)data[size - 1] : 0;   // full 0..255
    unsigned sel = size > 1 ? (unsigned char)data[size - 2] : 0;

    // ---------------- UTF-8 variant (new route) ----------------
    {
        std::string aff;
        aff += "SET UTF-8\n";
        aff += "COMPOUNDFLAG X\n";
        aff += "COMPOUNDMIN " + std::to_string(cpdmin) + "\n";
        if ((sel & 1) && word.size() >= 3) {
            // CHECKCOMPOUNDPATTERN endchars beginchars replacement
            size_t a = 1 + ((sel >> 1) & 3) % (word.size() - 2);
            size_t b = a + 1 + ((sel >> 3) & 3) % (word.size() - a - 1);
            if (b > word.size()) b = word.size();
            std::string t1 = sanitize(word.substr(0, a));
            std::string t2 = sanitize(word.substr(a, b - a));
            std::string t3 = sanitize(word.substr(b < word.size() ? b : 0, 1 + ((sel >> 5) & 7)));
            if (!t1.empty() && !t2.empty() && !t3.empty()) {
                aff += "CHECKCOMPOUNDPATTERN 1\n";
                aff += "CHECKCOMPOUNDPATTERN " + t1 + " " + t2 + " " + t3 + "\n";
            }
        }
        if (sel & 0x80)
            aff += "CHECKCOMPOUNDTRIPLE\nSIMPLIFIEDTRIPLE\n";
        aff.append(affp, affsize);

        std::string dic(dicp, dicsize);
        if (dic.empty())
            dic = "2";
        if (dic[dic.size() - 1] != '\n')
            dic += "\n";
        // seed compound-able stems from the word halves
        if (word.size() >= 2) {
            size_t half = word.size() / 2;
            std::string s1 = sanitize(word.substr(0, half));
            std::string s2 = sanitize(word.substr(half));
            dic += s1 + "/X\n";
            dic += s2 + "/X\n";
        }

        write_file("/tmp/h2u.aff", aff.data(), aff.size());
        write_file("/tmp/h2u.dic", dic.data(), dic.size());

        Hunspell u("/tmp/h2u.aff", "/tmp/h2u.dic");
        const char* enc = u.get_dic_encoding();
        bool is_utf8 = enc && std::strcmp(enc, "UTF-8") == 0;

        int info = 0;
        std::string root;
        if (!u.spell(word, &info, &root)) {
            std::vector<std::string> sugs = u.suggest(word);
            // mutate the dictionary: forbid a suggested stem (or root) and
            // re-run suggestion, exercising compound_check with forbidden
            // homonyms on the same short candidates.
            std::string victim;
            if (!sugs.empty())
                victim = sugs[0];
            else if (word.size() >= 2)
                victim = word.substr(0, word.size() / 2);
            if (!victim.empty()) {
                u.remove(victim);
                if (is_utf8 || (sel & 0x40))
                    u.suggest(word);
            }
        } else if (!root.empty()) {
            u.remove(root);
            u.suggest(word);
        }
    }

    // ---------------- anchor: reference mapping ----------------
    write_file("/tmp/test.aff", affp, affsize);
    write_file("/tmp/test.dic", dicp, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
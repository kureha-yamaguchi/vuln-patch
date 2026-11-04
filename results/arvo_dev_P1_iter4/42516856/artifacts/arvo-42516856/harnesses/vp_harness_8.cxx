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

// H7: COMPLEXPREFIXES variant. Same bytes->(word, aff, dic) mapping as the
// reference harness, but first drive the input through a dictionary whose
// aff is prefixed with the COMPLEXPREFIXES directive. SuggestMgr::suggest
// then reverses the word (reverseword) before the candidate generators feed
// testsug -> checkword -> compound_check, so compound_check indexes a
// reversed candidate against the fuzzer-owned CHECKCOMPOUNDPATTERN /
// COMPOUNDMIN data. Hunspell::analyze and Hunspell::add are also driven on
// that variant before the anchor call.

static bool write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (!f)
        return false;
    if (n)
        f.write(buf, n);
    f.close();
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    // first byte is the length of the word (same as the reference harness)
    size_t wordlen = static_cast<size_t>(static_cast<int>(data[0]) & 0xff);
    // the reference harness uses a signed char; keep its semantics for
    // negative values (they never pass "wordlen > size" there either way
    // because the int is negative and compared as size_t -> huge).
    if (static_cast<signed char>(data[0]) < 0)
        return 0;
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

    // ---- Variant: COMPLEXPREFIXES dialect -------------------------------
    {
        std::string aff2("COMPLEXPREFIXES\n");
        aff2.append(affp, affsize);
        if (!write_file("/tmp/cpx_test.aff", aff2.data(), aff2.size()))
            return 0;
        if (!write_file("/tmp/cpx_test.dic", dicp, dicsize))
            return 0;

        Hunspell cpx("/tmp/cpx_test.aff", "/tmp/cpx_test.dic");

        // morphological analysis on the complex-prefix dictionary
        std::vector<std::string> an = cpx.analyze(word);
        (void)an;

        if (!cpx.spell(word)) {
            // suggest reverses the word internally, then runs the
            // candidate generators (swapchar, forgotchar, extrachar, ...)
            // with cpdsuggest=1 into compound_check
            cpx.suggest(word);
        }

        // runtime dictionary mutation: add a prefix of the word, then
        // suggest again so compound_check's first-word lookup can succeed
        // on a fuzzer-chosen split point of the reversed candidate
        if (word.size() >= 2) {
            std::string head = word.substr(0, word.size() / 2);
            cpx.add(head);
            std::string tail = word.substr(word.size() / 2);
            cpx.add(tail);
            if (!cpx.spell(word))
                cpx.suggest(word);
        }
    }

    // ---- Anchor: reference mapping, unmodified aff/dic ------------------
    if (!write_file("/tmp/test.aff", affp, affsize))
        return 0;
    if (!write_file("/tmp/test.dic", dicp, dicsize))
        return 0;

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
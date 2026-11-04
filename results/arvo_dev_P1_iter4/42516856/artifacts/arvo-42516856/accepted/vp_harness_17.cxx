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

// H7: drive SuggestMgr::testsug -> checkword -> AffixMgr::compound_check
// through COMPLEXPREFIXES mode, where SuggestMgr::suggest reverses the word
// (reverseword / reverseword_utf) before generating candidates.
//
// Byte mapping is kept identical to the reference harness:
//   data[0]          = word length
//   data[1..wl]      = word
//   rest             = aff (first half) + dic (second half)
// The variant aff is the same fuzz-owned aff bytes with a COMPLEXPREFIXES
// header (and a fuzz-chosen COMPOUNDMIN taken from the last byte, unclamped)
// spliced in front so the library starts inside the complex-prefix dialect.

static void write_file(const char* path, const char* p, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(p, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;
    const unsigned char tail = udata[size - 1];

    // use first byte as len of following word (same as reference harness)
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affp = data;
    const char* dicp = data + affsize;

    // ---- Variant route: COMPLEXPREFIXES dialect -------------------------
    {
        std::string aff;
        aff += "COMPLEXPREFIXES\n";
        aff += "COMPOUNDMIN ";
        aff += std::to_string((unsigned)tail);
        aff += "\n";
        aff.append(affp, affsize);

        write_file("/tmp/test_cp.aff", aff.data(), aff.size());
        write_file("/tmp/test_cp.dic", dicp, dicsize);

        Hunspell cp("/tmp/test_cp.aff", "/tmp/test_cp.dic");

        // spell path (HunspellImpl::checkword -> compound_check, is_sug=0)
        bool ok = cp.spell(word);
        if (!ok) {
            // suggest path: reverseword(_utf) -> generators -> testsug ->
            // SuggestMgr::checkword(cpdsuggest=1) -> compound_check
            std::vector<std::string> s1 = cp.suggest(word);
            // abbreviation path: suggest re-run on word + '.'
            std::string dotted(word);
            dotted.push_back('.');
            std::vector<std::string> s2 = cp.suggest(dotted);
            // re-spell suggestions (re-enters checkword on derived strings)
            size_t n = 0;
            for (size_t j = 0; j < s1.size() && n < 4; ++j, ++n)
                cp.spell(s1[j]);
            (void)s2;
        }
    }

    // ---- Anchor: reference mapping, unchanged -----------------------------
    write_file("/tmp/test.word", data - wordlen, wordlen);
    write_file("/tmp/test.aff", affp, affsize);
    write_file("/tmp/test.dic", dicp, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
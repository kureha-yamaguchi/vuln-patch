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

// Probes HashMgr teardown (the double-free root cause in ~HashMgr after
// parse_aliasf/decode_flags) via public Hunspell entry points that the
// existing harnesses do not call: suffix_suggest, input_conv, get_langnum,
// and spell() with its info/root out-params. Same bytes-to-files mapping as
// the reference harness, so the recorded PoC remains a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *udata, size_t size)
{
    const char *data = reinterpret_cast<const char *>(udata);
    if (size < 1)
        return 0;

    // Same as reference: first byte (as signed char) is word length.
    int wordlen = static_cast<signed char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::ofstream wrd("/tmp/test.word", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    wrd.write(data, wordlen);
    wrd.close();

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // New route 1: input conversion table (ICONV) applied to the word.
        std::string converted;
        bool conv_ok = dict.input_conv(word, converted);
        const std::string &probe = conv_ok ? converted : word;

        // New route 2: spell with info/root out-params (different mode).
        int info = 0;
        std::string root;
        bool good = dict.spell(probe, &info, &root);

        // New route 3: suffix_suggest walks hash entries' flag arrays
        // (the same alias-decoded flag storage that ~HashMgr releases).
        std::vector<std::string> sfx = dict.suffix_suggest(probe);
        if (!root.empty()) {
            std::vector<std::string> sfx2 = dict.suffix_suggest(root);
            (void)sfx2;
        }
        for (size_t i = 0; i < sfx.size() && i < 4; ++i) {
            int info2 = 0;
            (void)dict.spell(sfx[i], &info2, NULL);
        }

        (void)dict.get_langnum();

        // Consistency oracle: spell() should be deterministic for the same
        // word on an unchanged dictionary.
        int info3 = 0;
        std::string root3;
        bool good2 = dict.spell(probe, &info3, &root3);
        if (good != good2) {
            fprintf(stderr, "[oracle:spell-nondeterministic] first=%d second=%d\n",
                    (int)good, (int)good2);
            std::abort();
        }

        // Second HashMgr over the same aff/dic: destruction then iterates
        // m_HMgrs and runs ~HashMgr twice on independently parsed aliasf.
        dict.add_dic("/tmp/test.dic");

        if (!good)
            dict.suggest(probe);
        // dict destroyed here -> Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl
        // -> HashMgr::~HashMgr (for each HashMgr).
    }

    return 0;
}
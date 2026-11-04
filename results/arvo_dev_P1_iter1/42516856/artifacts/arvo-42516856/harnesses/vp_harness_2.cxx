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
#include <algorithm>

// Variant-analysis harness for the compound_check heap-buffer-overflow.
// The bytes-to-API mapping matches the reference affdicfuzzer:
//   byte 0      -> word length
//   next N      -> the word
//   rest        -> split in half: first half .aff, second half .dic
// Before the anchored spell()/suggest() call, the same parsed dictionary
// is driven through other public entry points that reach compound_check.
// The main one is spell() on the swap candidates suggest() would generate.
// spell() goes through HunspellImpl::checkword rather than
// SuggestMgr::checkword, so it is a different path into the same code.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size)
{
    const char* data = reinterpret_cast<const char*>(udata);
    if (size < 1)
        return 0;

    // Same semantics as the reference harness: data[0] is treated as a signed char.
    int wordlen = static_cast<signed char>(data[0]);
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    {
        std::ofstream wrd("/tmp/test.word", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        wrd.write(data, wordlen);
        wrd.close();
    }

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- EXPLORE BEFORE ANCHOR ----

    // 1) Spell with info/root, reaching HunspellImpl::checkword -> compound_check.
    {
        int info = 0;
        std::string root;
        (void)dict.spell(word, &info, &root);
        (void)dict.get_dic_encoding();
    }

    // 2) Feed suggestion-style candidates (adjacent swaps, double swaps,
    //    deletions) to spell(). This drives compound_check with
    //    is_sug == 0 / wordnum == 0 on the same mutated strings that
    //    swapchar() would have handed to SuggestMgr::checkword.
    if (word.size() >= 2 && word.size() <= 64) {
        std::string cand(word);
        for (size_t i = 0; i + 1 < cand.size(); ++i) {
            std::swap(cand[i], cand[i + 1]);
            (void)dict.spell(cand);
            std::swap(cand[i], cand[i + 1]);
        }
        if (cand.size() == 4 || cand.size() == 5) {
            cand[0] = word[1];
            cand[1] = word[0];
            cand[2] = word[2];
            cand[cand.size() - 2] = word[cand.size() - 1];
            cand[cand.size() - 1] = word[cand.size() - 2];
            (void)dict.spell(cand);
            if (cand.size() == 5) {
                cand[0] = word[0];
                cand[1] = word[2];
                cand[2] = word[1];
                (void)dict.spell(cand);
            }
        }
        // extrachar-like deletions (bounded)
        size_t lim = std::min<size_t>(word.size(), 16);
        for (size_t i = 0; i < lim; ++i) {
            std::string del(word);
            del.erase(i, 1);
            if (!del.empty())
                (void)dict.spell(del);
        }
    }

    // 3) Morphological analysis family on the same word and dictionary.
    if (word.size() <= 64) {
        std::vector<std::string> an = dict.analyze(word);
        std::vector<std::string> st = dict.stem(word);
        if (!an.empty()) {
            std::vector<std::string> st2 = dict.stem(an);
            (void)st2;
        }
        std::vector<std::string> gen = dict.generate(word, word);
        (void)gen;
        std::vector<std::string> ss = dict.suffix_suggest(word);
        (void)ss;
        (void)st;
    }

    // ---- ANCHOR (same as reference) ----
    if (!dict.spell(word))
        dict.suggest(word);

    // ---- After anchor (only runs where the known crash is fixed) ----
    // Re-entrant use: add the word at runtime and query again.
    if (!word.empty() && word.size() <= 64) {
        dict.add(word);
        bool ok = dict.spell(word);
        (void)ok;
        std::vector<std::string> s2 = dict.suggest(word + word);
        (void)s2;
        dict.remove(word);
        if (!dict.spell(word))
            dict.suggest(word);
    }

    return 0;
}
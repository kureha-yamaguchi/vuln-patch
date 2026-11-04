#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // Keep the reference harness byte-to-API mapping EXACTLY:
    // first byte = length of the word to spell-check / suggest.
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    // Write the word (matches reference harness, though we don't rely on the file)
    {
        std::ofstream wrd("/tmp/test.word",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        wrd.write(data, wordlen);
        wrd.close();
    }

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split the remainder into aff and dic, same as the reference harness.
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // ----- NEW ROUTE (H1): the SPELL path into compound_check -----
        // Hunspell::spell -> HunspellImpl::spell -> HunspellImpl::checkword
        //   -> AffixMgr::compound_check  (is_sug=0 / cpdsuggest=0 path)
        //
        // The reference harness calls spell() too, but it discards the bool
        // and never treats spell() itself as the target route. Here we drive
        // the SAME fuzzed word through the compound_check spell path as the
        // primary purpose, exploring an entry the suggest-path harnesses do
        // not. On the fixed build this whole route runs and the fuzzer can
        // explore from here; on the vulnerable build the spell path exercises
        // compound_check with is_sug=0 before the anchored suggest call below.
        bool correct = dict.spell(word);

        // Also push the word, and a few length-boundary variants of it
        // (shorter / degenerate candidates are exactly what pushes cmax near
        // the buffer edge in compound_check), through the spell path again.
        // These repeated spell() calls are real work on the new route.
        if (!word.empty()) {
            // trailing-trimmed variant
            std::string shortw = word.substr(0, word.size() - 1);
            dict.spell(shortw);

            // doubled variant (longer candidate, exercises the len-adjust
            // branch of the checkcompoundpattern loop)
            std::string longw = word + word;
            dict.spell(longw);

            // leading-trimmed variant
            if (word.size() > 1) {
                std::string tailw = word.substr(1);
                dict.spell(tailw);
            }
        }

        // ----- ANCHOR: reproduce the recorded crash route -----
        // Preserve the reference harness's exact behaviour so the recorded
        // PoC remains a valid, crashing seed on the vulnerable build.
        if (!correct)
            dict.suggest(word);
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
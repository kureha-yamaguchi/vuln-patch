#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

// Keep the reference harness's byte-to-API mapping EXACTLY for the PoC anchor:
//   data[0] = word length, followed by the word, then the rest split in half
//   into .aff and .dic. Then diverge: drive the parsed dictionary through the
//   suggest() mutator chain (extrachar / forgotchar / swapchar) with additional
//   short/length-varied candidate words carved from the fuzz bytes, so that the
//   extrachar branch (H5) sees candidates one char shorter than the input and
//   pushes cmax toward the buffer boundary in compound_check.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    // ---- identical carve to the reference harness ----
    int wordlen = p[0];
    const char* cur = p + 1;
    size_t rem = size - 1;

    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(cur, static_cast<size_t>(wordlen));
    cur += wordlen;
    rem -= wordlen;

    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(cur, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(cur + affsize, dicsize);
        dic.close();
    }

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // ---- ANCHOR: reproduce the reference harness's call path exactly ----
        // This is the route that makes the recorded PoC a valid seed and drives
        // suggest() -> swapchar/extrachar -> testsug -> checkword -> compound_check.
        if (!dict.spell(word)) {
            dict.suggest(word);
        }

        // ---- EXPLORE around the anchor (runs on the FIXED build) ----
        // H5: extrachar generates candidates one char SHORTER than the input and
        // routes them through testsug->checkword->compound_check. Shorter words
        // are exactly what pushes cmax = len - cpdmin + 1 near / past the buffer.
        // Drive several length-varied words so the fuzzer can explore the
        // extrachar (and forgotchar / swapchar) mutators with the controlling
        // field -- candidate length -- taken straight from the fuzz bytes.

        if (!word.empty()) {
            // Candidate lengths carved from the fuzz payload, NOT clamped to
            // "safe" values -- give libFuzzer the whole range.
            // Use trailing bytes as a length selector so mutations vary it.
            size_t sel = (size >= 2) ? static_cast<size_t>(data[size - 1]) : 0;

            // 1) a trimmed word (shorter -> extrachar-style boundary pressure)
            {
                size_t keep = (word.size() > 1) ? (sel % word.size()) : word.size();
                std::string shortw = word.substr(0, keep);
                if (!shortw.empty()) {
                    if (!dict.spell(shortw))
                        dict.suggest(shortw);
                }
            }

            // 2) a word padded by one char (longer -> forgotchar-style path)
            {
                std::string longw = word;
                longw.push_back(static_cast<char>(sel & 0xff));
                if (!dict.spell(longw))
                    dict.suggest(longw);
            }

            // 3) the raw word again through suggest only, to exercise the
            //    compound suggestion cycle (cpdsuggest==1) independent of spell.
            {
                dict.suggest(word);
            }

            // 4) a single-character candidate: the most degenerate length that
            //    stresses setcminmax / cmax adjustment in compound_check.
            {
                std::string tiny(1, word[0]);
                if (!dict.spell(tiny))
                    dict.suggest(tiny);
            }
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
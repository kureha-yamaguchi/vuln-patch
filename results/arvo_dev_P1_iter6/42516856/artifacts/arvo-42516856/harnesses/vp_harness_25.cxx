#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// H7: SuggestMgr::twowords — reached via Hunspell::suggest in the cpdsuggest==1
// pass, where every substring of the word is handed to checkword(cpdsuggest=1)
// -> compound_check. Short substrings make cmax / the pattern3 compare run past
// the substring's end: the same root cause as the recorded crash, different site.
//
// We keep the reference harness's byte-to-API mapping EXACTLY for the main input
// (first byte = word length, then word, then split the remainder in half into
// .aff and .dic), so the recorded PoC still reproduces the anchored crash. Then
// we EXPLORE around that anchor by driving the same parsed dictionary state
// through additional suggest() calls on word variants engineered to exercise the
// twowords() split path (words that split cleanly, forcing per-substring
// compound_check calls).

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data_in, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

    // --- reference byte-to-API mapping (kept verbatim so the PoC reproduces) ---
    int wordlen = data[0];     // signed char promotion, exactly as reference
    ++data;
    --size;
    if (wordlen > (int)size)
        return 0;
    if (wordlen < 0)
        return 0;

    write_file("/tmp/test.word", data, wordlen);

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- ANCHOR: identical to the reference harness ---------------------------
    // This is the exact call sequence that reproduces the recorded crash; the
    // PoC drives swapchar -> testsug -> checkword -> compound_check here.
    if (!dict.spell(word))
        dict.suggest(word);

    // --- EXPLORE: drive the SAME dictionary state into SuggestMgr::twowords ---
    // twowords() splits the candidate word at every interior position, forming a
    // left and a right substring, and in the cpdsuggest==1 pass feeds each to
    // checkword(cpdsuggest=1) -> compound_check. Short substrings (shorter than
    // cpdmin+pattern3) make cmax / the pattern3 compare drift past the end of
    // the substring buffer: the same unchecked bound the PoC hits, at a sibling
    // call site the fix on the swapchar path would not cover.
    //
    // To maximise the chance that the generators reach twowords() (it runs late
    // in SuggestMgr::suggest, only when earlier generators leave room), we
    // suggest on word variants built by splicing a separator / extra char into
    // the fuzzed word, which also makes the two-part split land on different
    // boundaries relative to any CHECKCOMPOUNDPATTERN entry in the .aff.
    if (!word.empty()) {
        // Variant A: internal split points produced by removing a middle char,
        // which shortens one half and shifts cmax vs. pattern positions.
        for (size_t cut = 1; cut + 1 < word.size() && cut < 8; ++cut) {
            std::string w2 = word;
            w2.erase(cut, 1);
            if (!w2.empty() && !dict.spell(w2))
                dict.suggest(w2);
        }

        // Variant B: duplicate the first char, yielding a candidate one byte
        // longer so twowords() substrings straddle the pattern boundary
        // differently (forgotchar-like shift, different split alignment).
        {
            std::string w3;
            w3.push_back(word[0]);
            w3 += word;
            if (!dict.spell(w3))
                dict.suggest(w3);
        }

        // Variant C: a very short prefix of the word. Below cpdmin this makes
        // twowords()'s substrings even shorter, driving cmax at/after the end
        // of the substring in compound_check.
        {
            std::string w4 = word.substr(0, (word.size() > 3 ? 3 : word.size()));
            if (!w4.empty() && !dict.spell(w4))
                dict.suggest(w4);
        }
    }

    return 0;
}
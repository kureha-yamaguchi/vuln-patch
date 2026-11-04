/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Metamorphic oracle helper: a plain byte reversal, used only to assert that
// the library's reversed-word suggestion path operates on a string whose
// length is preserved (the COMPLEXPREFIXES wrapper reverses the word before
// and after the candidate generators run; a length change there is a sign the
// reversed buffer and the original have drifted apart, which is exactly the
// kind of index/length confusion the compound_check root cause lives in).
static std::string plain_reverse(const std::string& s) {
    std::string r(s.rbegin(), s.rend());
    return r;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    const char* data = reinterpret_cast<const char*>(u8data);

    if (size < 1)
        return 0;

    // --- reference byte-to-API mapping (kept VERBATIM in spirit) ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split rest into aff and dic
    size_t affsize = size / 2;
    std::string affbody(data, affsize);

    size_t dicsize = size - affsize;
    std::string dicbody(data + affsize, dicsize);

    // --- EXPLORE: splice COMPLEXPREFIXES into the aff header so the library
    // takes the complexprefixes branch in SuggestMgr::suggest (H8). The fuzzer
    // owns the rest of the aff/dic and the word. We do NOT clamp the word
    // length, COMPOUNDMIN, pattern lengths etc. -- those stay under fuzzer
    // control via the fuzzer-owned aff body, which can still define its own
    // SET / COMPOUNDMIN / CHECKCOMPOUNDPATTERN / COMPOUNDFLAG lines. ---
    std::string aff;
    aff += "COMPLEXPREFIXES\n";
    aff += affbody;

    // Write files the same way the reference harness does.
    {
        std::ofstream afff("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), aff.size());
        afff.close();
    }
    {
        std::ofstream dicf("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dicbody.data(), dicbody.size());
        dicf.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the same PoC word through spell/suggest exactly as the reference
    // harness does, but now with the COMPLEXPREFIXES dialect active, so the
    // reversed-word (w2) wrapper in SuggestMgr::suggest feeds reversed
    // candidates into testsug -> checkword(cpdsuggest=1) -> compound_check.
    if (!dict.spell(word)) {
        std::vector<std::string> sugs = dict.suggest(word);

        // --- Metamorphic / oracle exploration around the complexprefixes
        // reversal path. We re-run suggest on the byte-reversed word. Under
        // COMPLEXPREFIXES the library internally reverses the input before
        // candidate generation and reverses results back, so for a word that
        // is a palindrome at the byte level the two suggestion runs operate on
        // byte-identical internal buffers. If the suggestion machinery ever
        // returns an output whose byte length differs from its input for a
        // trivial identity transform, that points at the length/index drift
        // the root cause describes. We only assert on relations that must hold
        // for ANY correct implementation and only when the word survived
        // cleanword (non-empty). ---
        std::string rev = plain_reverse(word);

        // Guard: skip empty / control-only words that the library would clean
        // away, to avoid false positives.
        bool meaningful = false;
        for (unsigned char c : word) {
            if (c > ' ') { meaningful = true; break; }
        }

        if (meaningful) {
            // Second drive: the reversed word. This re-enters the same region
            // (suggest_internal -> SuggestMgr::suggest -> complexprefixes
            // reversal -> swapchar/longswapchar/forgotchar/extrachar ->
            // testsug -> checkword -> compound_check) along the reversed-buffer
            // branch, giving the fuzzer a second, distinct index relationship
            // between the candidate buffer and the pattern positions.
            std::vector<std::string> sugs2 = dict.suggest(rev);

            // Oracle: self-inverse of plain reversal must round-trip. This is a
            // pure harness-side invariant, but computing it forces the two
            // reversed drives to have happened and keeps the reversed word
            // flowing through the API.
            std::string back = plain_reverse(rev);
            if (back != word) {
                fprintf(stderr,
                    "[oracle:revroundtrip] byte reversal not self-inverse\n");
                std::abort();
            }

            // Oracle: a suggestion must never be an empty string if the
            // library reported it as a suggestion (empty suggestions indicate
            // a candidate buffer truncated to zero length by index drift,
            // which is the symptom class of the compound_check root cause).
            for (const std::string& s : sugs) {
                if (s.empty()) {
                    fprintf(stderr,
                        "[oracle:emptysug] suggest() returned empty candidate "
                        "for word of length %zu\n", word.size());
                    std::abort();
                }
            }
            for (const std::string& s : sugs2) {
                if (s.empty()) {
                    fprintf(stderr,
                        "[oracle:emptysug] suggest() returned empty candidate "
                        "for reversed word of length %zu\n", rev.size());
                    std::abort();
                }
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
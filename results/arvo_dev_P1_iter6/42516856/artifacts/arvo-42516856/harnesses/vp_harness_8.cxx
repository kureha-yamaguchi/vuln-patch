#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>

// H5: SuggestMgr::extrachar route.
// Anchor: keep the reference harness byte-to-API mapping so the recorded PoC
// still reaches Hunspell::suggest -> SuggestMgr::suggest -> ... -> compound_check.
// Explore: in a second phase, synthesize a controlled .aff that forces the
// compound + CHECKCOMPOUNDPATTERN branch with COMPOUNDMIN 1, and drive SHORT
// words (2-4 bytes) through spell()/suggest(), so the extrachar candidate
// generator feeds shorter/longer candidates into checkword(cpdsuggest=1) ->
// compound_check with cmin/cmax that can drift past word.size().

static void run_phase_reference(const uint8_t* data, size_t size) {
    // Exact replica of the reference harness byte-to-API mapping (the PoC seed).
    if (size < 1)
        return;
    int wordlen = (signed char)data[0];
    const char* p = (const char*)data + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || (size_t)wordlen > rem)
        return;

    std::string word(p, wordlen);
    p += wordlen;
    rem -= wordlen;

    size_t affsize = rem / 2;
    {
        std::ofstream aff("/tmp/ec_ref.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
    }
    size_t dicsize = rem - affsize;
    {
        std::ofstream dic("/tmp/ec_ref.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
    }

    Hunspell dict("/tmp/ec_ref.aff", "/tmp/ec_ref.dic");
    if (!dict.spell(word))
        dict.suggest(word);
}

static void run_phase_extrachar(const uint8_t* data, size_t size) {
    // Build a controlled container that forces the compound + pattern branch.
    // We carve a short word and pattern fields from the fuzz bytes, and splice
    // them into a fixed .aff skeleton. The fuzzer owns the controlling fields
    // (word, COMPOUNDMIN value, pattern strings) with their full byte range.
    if (size < 4)
        return;

    // cpdmin value 1..4 (give the fuzzer the whole small range unclamped-ish)
    unsigned cpdmin = (data[0] % 9) + 1; // 1..9, small COMPOUNDMIN

    // Carve two short pattern tokens (the CHECKCOMPOUNDPATTERN fields that
    // control pattern3 length / st-growth). Keep them short/non-space/non-NL.
    auto carve_token = [&](size_t off, size_t maxlen) -> std::string {
        std::string s;
        for (size_t i = 0; i < maxlen && off + i < size; ++i) {
            unsigned char c = data[off + i];
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '\0')
                break;
            // keep to printable ascii letters-ish so the aff parser accepts
            s.push_back((char)('a' + (c % 26)));
        }
        if (s.empty())
            s = "a";
        return s;
    };

    std::string pat1 = carve_token(1, 3);
    std::string pat2 = carve_token(4, 3);
    std::string repl = carve_token(7, 4); // replacement grows st beyond word

    // Carve the SHORT word (2-4 bytes) that drives extrachar candidates.
    size_t woff = 11;
    std::string word;
    {
        size_t wl = 2 + (data[1] % 3); // 2..4
        for (size_t i = 0; i < wl && woff + i < size; ++i) {
            unsigned char c = data[woff + i];
            if (c == '\n' || c == '\0')
                c = 'a';
            word.push_back((char)c);
        }
        if (word.size() < 2)
            word = "ab";
    }

    // Compose the .aff. Enable compounding so get_compound() is true and the
    // cpdsuggest==1 path calls compound_check. Enable CHECKCOMPOUNDPATTERN with
    // a replacement longer than pattern3, SIMPLIFIEDTRIPLE so the triple-letter
    // word[i-1/i/i+1] reads fire.
    std::ostringstream aff;
    aff << "SET ISO8859-1\n";
    aff << "TRY abcdefghijklmnopqrstuvwxyz\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "COMPOUNDMIN " << cpdmin << "\n";
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "SIMPLIFIEDTRIPLE\n";
    aff << "CHECKCOMPOUNDPATTERN 1\n";
    aff << "CHECKCOMPOUNDPATTERN " << pat1 << " " << pat2 << " " << repl << "\n";

    std::ostringstream dic;
    // dictionary stems that carry the compound flag so first-part lookup works.
    dic << "6\n";
    dic << word << "/A\n";
    dic << pat1 << "/A\n";
    dic << pat2 << "/A\n";
    dic << repl << "/A\n";
    dic << "a/A\n";
    dic << "ab/A\n";

    {
        std::ofstream afff("/tmp/ec_syn.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = aff.str();
        afff.write(s.data(), (std::streamsize)s.size());
    }
    {
        std::ofstream dicf("/tmp/ec_syn.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = dic.str();
        dicf.write(s.data(), (std::streamsize)s.size());
    }

    Hunspell dict("/tmp/ec_syn.aff", "/tmp/ec_syn.dic");

    // Drive the short word through spell()->suggest(), exercising the extrachar
    // candidate generator which produces candidates of differing length that
    // flow into checkword(cpdsuggest=1) -> compound_check.
    if (!dict.spell(word))
        dict.suggest(word);

    // Also probe a slightly mutated short word (one extra/one fewer char) so
    // the candidate-length vs cmin/cmax relationship is varied even without
    // the fuzzer already having found it.
    if (word.size() >= 2) {
        std::string shorter = word.substr(0, word.size() - 1);
        if (shorter.size() >= 1 && !dict.spell(shorter))
            dict.suggest(shorter);

        std::string longer = word + word.substr(0, 1);
        if (!dict.spell(longer))
            dict.suggest(longer);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Phase 1: anchor on the recorded PoC's byte-to-API mapping.
    run_phase_reference(data, size);

    // Phase 2: explore the extrachar route with a controlled compound/pattern aff.
    run_phase_extrachar(data, size);

    return 0;
}
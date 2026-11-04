/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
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

// H5: SuggestMgr::extrachar.
//
// extrachar() produces candidates one byte SHORTER than the word by deleting
// one character at a time, then feeds them to testsug -> checkword(cpdsuggest=1)
// -> compound_check. If the word is already short (2-4 bytes) and COMPOUNDMIN
// is small (1), the cmin/cmax that setcminmax computes from the (now shorter)
// candidate, combined with a CHECKCOMPOUNDPATTERN whose pattern3 pushes the
// split index i past the candidate buffer, makes compound_check read one byte
// beyond the heap copy of the candidate.
//
// Route: we build a deterministic .aff that *forces* the compound-suggestion
// path (get_compound() true) with COMPOUNDMIN 1 and a CHECKCOMPOUNDPATTERN
// entry, and a matching .dic. We let the fuzzer own the short word and splice
// a couple of fuzz bytes into the pattern fields so later mutations explore
// different pattern lengths/positions. We drive both spell() (-> checkword ->
// compound_check) and suggest() (-> extrachar -> checkword -> compound_check),
// in that order, so on a fixed build the whole range is explored.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve a short word (2-4 bytes) from the fuzz input. extrachar shrinks it
    // by one, so it must be long enough to produce a candidate but short enough
    // that cmax/pattern math runs off the end.
    size_t wordlen = (data[0] % 3) + 2;   // 2..4
    if (wordlen > size - 1)
        wordlen = size - 1;
    if (wordlen < 1)
        return 0;

    // Build the word from the fuzz bytes, mapped to plain ASCII letters so the
    // dictionary lookup for the first compound part can actually succeed.
    std::string word;
    word.reserve(wordlen);
    for (size_t i = 0; i < wordlen && (1 + i) < size; ++i) {
        unsigned char c = data[1 + i];
        // keep it as a printable 8-bit letter-ish byte; do not clamp away the
        // high bit entirely so odd bytes still flow through.
        if (c == '\0' || c == '\n' || c == '\r' || c == ' ' || c == '\t')
            c = 'a' + (c % 26);
        word.push_back(static_cast<char>(c));
    }
    if (word.empty())
        return 0;

    // Fuzz-controlled pattern characters, so mutations vary pattern3 content
    // and length relative to the candidate. Take two bytes from near the end.
    char p0 = 'a';
    char p1 = 'b';
    if (size >= 3) {
        unsigned char b = data[size - 1];
        p0 = (b == '\0' || b == '\n') ? 'a' : static_cast<char>('a' + (b % 26));
    }
    if (size >= 4) {
        unsigned char b = data[size - 2];
        p1 = (b == '\0' || b == '\n') ? 'b' : static_cast<char>('a' + (b % 26));
    }

    // Build a deterministic .aff that steers execution into compound_check on
    // the cpdsuggest path, with a small COMPOUNDMIN and a CHECKCOMPOUNDPATTERN.
    std::ostringstream aff;
    aff << "SET ISO8859-1\n";
    aff << "TRY abcdefghijklmnopqrstuvwxyz\n";
    aff << "COMPOUNDMIN 1\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "SIMPLIFIEDTRIPLE\n";
    aff << "CHECKCOMPOUNDPATTERN 1\n";
    // pattern pattern2 [pattern3 [replacement]]
    // Use a replacement longer than pattern3 so 'st' can grow and drive i past
    // the candidate buffer; pattern3 fuzz-controlled.
    aff << "CHECKCOMPOUNDPATTERN " << p0 << " " << p1 << " "
        << p0 << p1 << " " << p0 << p1 << p0 << p1 << "\n";

    // Build a matching .dic carrying the compound flag so the first-part lookup
    // succeeds. Include short stems and the pattern letters.
    std::ostringstream dic;
    std::vector<std::string> stems;
    stems.push_back(word);
    stems.push_back(std::string(1, p0));
    stems.push_back(std::string(1, p1));
    stems.push_back(std::string() + p0 + p1);
    // also a single-letter stem from the first word char
    stems.push_back(std::string(1, word[0]));

    dic << stems.size() << "\n";
    for (size_t i = 0; i < stems.size(); ++i) {
        if (stems[i].empty())
            dic << "x/A\n";
        else
            dic << stems[i] << "/A\n";
    }

    std::string affstr = aff.str();
    std::string dicstr = dic.str();

    {
        std::ofstream a("/tmp/test.aff",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        a.write(affstr.data(), affstr.size());
    }
    {
        std::ofstream d("/tmp/test.dic",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        d.write(dicstr.data(), dicstr.size());
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the compound path through spell first (HunspellImpl::checkword ->
    // compound_check), a route distinct from the recorded suggest-only crash.
    bool ok = dict.spell(word);

    // Then drive the suggestion machinery; this exercises extrachar() which
    // builds the shorter candidates that go into checkword(cpdsuggest=1).
    if (!ok)
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
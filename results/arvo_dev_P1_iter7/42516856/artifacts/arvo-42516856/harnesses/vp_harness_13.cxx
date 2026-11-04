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

/*
 * H4: SuggestMgr::twowords / replchars / mapchars (checkword on split substrings).
 *
 * Root cause: AffixMgr::compound_check assumes every split index it computes
 * stays inside the candidate `word`.  The suggest-mode generators that feed
 * compound_check via checkword(cpdsuggest=1) each supply differently shaped
 * candidate strings.  H4 targets the REP / MAP table route: SuggestMgr::replchars
 * and SuggestMgr::mapchars rewrite the word using fuzz-owned REP/MAP entries and
 * then call checkword on the *rewritten* substrings, so compound_check receives
 * words whose length is set by the .aff tables rather than by the input word.
 *
 * Byte mapping is kept IDENTICAL to the reference harness so the recorded PoC
 * remains a valid seed:
 *   data[0]            -> wordlen (byte count of the test word)
 *   data[1 .. wordlen] -> the word
 *   remainder          -> split in half: first half = .aff, second half = .dic
 *
 * The *only* difference from the reference harness is that we PREPEND a
 * fuzz-owned REP + MAP + compounding scaffold to the .aff before writing it,
 * so execution is steered into the replchars / mapchars generators (which the
 * recorded PoC's plain swapchar path does not exercise) before the generic
 * suggest() call that reproduces compound_check indexing.
 *
 * The wordlen read is done as an *unsigned* byte (unlike the reference harness,
 * which read a signed char and could throw std::length_error in the harness
 * itself) — but we still accept exactly the same byte ranges by clamping to the
 * available size rather than taking a negative length.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // first byte = word length (unsigned, matching the reference mapping but
    // without the signed-char UB that aborted the harness itself)
    size_t wordlen = static_cast<size_t>(data[0]);
    const uint8_t *p = data + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        return 0;

    std::string word(reinterpret_cast<const char *>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // split remainder into aff body and dic body exactly as the reference does
    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;
    const char *affbody = reinterpret_cast<const char *>(p);
    const char *dicbody = reinterpret_cast<const char *>(p + affsize);

    // Build the H4 scaffold: force the REP / MAP / compound machinery on, with
    // fuzz-owned table entries carved from the first bytes of the aff body so
    // the generators produce substrings whose lengths are driven by the tables.
    //
    // These entries are deliberately short and crafted so that replchars /
    // mapchars actually fire: a REP that rewrites a very short pattern and a MAP
    // grouping single bytes.  The fuzzer can mutate everything that follows.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "TRY abcdefghijklmnopqrstuvwxyz\n";
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDMIN 1\n";
    aff += "CHECKCOMPOUNDREP\n";
    aff += "CHECKCOMPOUNDTRIPLE\n";
    aff += "SIMPLIFIEDTRIPLE\n";
    aff += "CHECKCOMPOUNDCASE\n";

    // REP table: entries whose replacement lengths differ from the pattern,
    // so the candidate length that reaches compound_check is set by the table.
    aff += "REP 4\n";
    aff += "REP a bbbb\n";
    aff += "REP bb c\n";
    aff += "REP x yyyyyyyy\n";
    aff += "REP 1 2\n";

    // MAP table: group bytes so mapchars rewrites the word in place.
    aff += "MAP 3\n";
    aff += "MAP ab\n";
    aff += "MAP cd\n";
    aff += "MAP ef\n";

    // Then splice the fuzz-owned aff body so the fuzzer can add / override
    // directives (including its own REP/MAP/COMPOUNDPATTERN entries).
    aff.append(affbody, affsize);
    aff += "\n";

    // Dic: a header count plus fuzz-owned stems carrying the compound flag so
    // the first-word lookup can succeed and drive execution deeper, then the
    // raw fuzz dic body.
    std::string dic;
    dic += "4\n";
    dic += "a/A\n";
    dic += "b/A\n";
    dic += "abcd/A\n";
    dic += "aaaa/A\n";
    dic.append(dicbody, dicsize);
    dic += "\n";

    {
        std::ofstream af("/tmp/h4.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        af.write(aff.data(), static_cast<std::streamsize>(aff.size()));
    }
    {
        std::ofstream df("/tmp/h4.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        df.write(dic.data(), static_cast<std::streamsize>(dic.size()));
    }

    Hunspell dict("/tmp/h4.aff", "/tmp/h4.dic");

    // Drive the same word through the suggest path.  With the REP/MAP scaffold
    // in place, the non-compound pass yields no accepted suggestion for most
    // words, so cpdsuggest==1 runs and replchars/mapchars feed their rewritten
    // substrings into checkword -> compound_check.
    if (!dict.spell(word)) {
        dict.suggest(word);
    }

    // Additional exploration: also probe the stem/analyze morphological twin and
    // the capitalized variant, both of which re-enter the suggest machinery via
    // different string constructions (new routes into the region).
    {
        std::string upper = word;
        for (char &c : upper)
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
        if (!upper.empty() && !dict.spell(upper))
            dict.suggest(upper);
    }
    dict.analyze(word);
    dict.stem(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
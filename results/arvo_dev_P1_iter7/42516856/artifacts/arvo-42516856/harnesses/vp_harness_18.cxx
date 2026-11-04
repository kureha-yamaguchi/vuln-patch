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

// H5: AffixMgr::compound_check, CHECKCOMPOUNDPATTERN replacement branch (scpd>0).
//
// Root cause: after st.replace() rewrites the candidate using a
// CHECKCOMPOUNDPATTERN entry whose replacement (pattern + pattern2) is LONGER
// than pattern3, len and cmax are recomputed from `st`, but the loop index `i`
// and later word[i±1] indexing are still relative to the original `word`. When
// the replacement grows the string, i can run past word.size().
//
// This harness keeps the reference harness's exact byte->API mapping for the
// recorded PoC (word = first data[0] bytes, then aff/dic split of the rest),
// but prepends a CHECKCOMPOUNDPATTERN scaffold to the .aff so that the
// compound-pattern replacement branch (scpd>0) is taken during compound_check.
// The pattern lines and a replacement longer than pattern3 are spliced in,
// with fuzz-owned content for the single pattern entry's fields.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // --- Reference harness byte-to-API mapping (keep EXACT for the PoC) ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Remaining bytes split into aff half and dic half (as reference does).
    size_t affsize = size / 2;
    std::string aff_fuzz(data, affsize);
    size_t dicsize = size - affsize;
    std::string dic_fuzz(data + affsize, dicsize);

    // --- Scaffold the .aff to force the CHECKCOMPOUNDPATTERN replacement branch ---
    // We prepend header/options that make compound_check both runnable and
    // take the scpd>0 path with a replacement longer than pattern3.
    //
    // Carve a few control bytes from the dic_fuzz region (unused by reference
    // semantics as a word source for this path) to vary the pattern fields.
    // These are given to the fuzzer in full range (not clamped to "safe").
    unsigned char c0 = dicsize > 0 ? (unsigned char)dic_fuzz[0] : 'x';
    unsigned char c1 = dicsize > 1 ? (unsigned char)dic_fuzz[1] : 'x';
    unsigned char c2 = dicsize > 2 ? (unsigned char)dic_fuzz[2] : 'x';
    unsigned char c3 = dicsize > 3 ? (unsigned char)dic_fuzz[3] : 'x';

    // Keep the pattern characters printable-ish so the aff parser accepts the
    // CHECKCOMPOUNDPATTERN line, but let the fuzzer drive which chars.
    auto mkc = [](unsigned char b) -> char {
        char c = (char)('a' + (b % 26));
        return c;
    };
    char pc0 = mkc(c0);
    char pc1 = mkc(c1);
    char pc2 = mkc(c2);
    char pc3 = mkc(c3);

    std::string aff;
    // Three-field form: `a/f b/f c` where replacement (a+b) can exceed c.
    // Make pattern3 short (1 char) and the replacement (pattern+pattern2) long
    // (several chars) so len grows and i can be pushed past word.size().
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDMIN 1\n";
    aff += "CHECKCOMPOUNDPATTERN 1\n";
    // pattern3 is the single trailing field; make it one char.
    // pattern / pattern2 are the first two fields; make the replacement longer.
    aff += "CHECKCOMPOUNDPATTERN ";
    aff += pc0; aff += pc1;      // pattern (field 1), length 2
    aff += ' ';
    aff += pc2; aff += pc3;      // pattern2 (field 2), length 2
    aff += ' ';
    aff += mkc(c0 ^ c1);        // pattern3 (field 3), length 1  -> replacement grows string
    aff += '\n';
    // Append the fuzz-owned aff bytes so other aff options (SET UTF-8, etc.)
    // can still be discovered by mutation.
    aff += aff_fuzz;

    // Build a dic that provides a couple of compound-capable stems so the
    // first-word lookup succeeds and execution descends into compound_check.
    std::string dic;
    dic += "4\n";
    // stems carrying COMPOUNDFLAG A; include the pattern chars so patterns match
    {
        std::string s1; s1 += pc0; s1 += pc1; s1 += "/A\n";
        std::string s2; s2 += pc2; s2 += pc3; s2 += "/A\n";
        std::string s3 = word.empty() ? std::string("abc/A\n") : (word + "/A\n");
        std::string s4 = "ab/A\n";
        dic += s1; dic += s2; dic += s3; dic += s4;
    }
    // Append fuzz-owned dic bytes too.
    dic += dic_fuzz;

    std::ofstream afff("/tmp/test.aff",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    afff.write(aff.data(), aff.size());
    afff.close();

    std::ofstream dicf("/tmp/test.dic",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dicf.write(dic.data(), dic.size());
    dicf.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the same word through the region. spell() reaches
    // HunspellImpl::checkword -> AffixMgr::compound_check (is_sug=0), a route
    // the reference harness also exercises but now through the compound-pattern
    // dialect; suggest() reaches it via SuggestMgr with cpdsuggest=1.
    if (!dict.spell(word))
        dict.suggest(word);

    // Also feed a couple of candidate words derived from the pattern replacement
    // so the scpd>0 branch has concrete words that start inside a pattern,
    // maximizing the chance the replacement grows the string past word.size().
    {
        std::string probe;
        probe += pc0; probe += pc1;
        probe += pc2; probe += pc3;
        probe += mkc(c0 ^ c1);
        if (!dict.spell(probe))
            dict.suggest(probe);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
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
// Root cause: in compound_check, after st.replace() rewrites the candidate
// using a CHECKCOMPOUNDPATTERN entry (pattern/pattern2 replacing pattern3),
// `len`/`cmax` are recomputed from `st`, but the code keeps indexing the
// ORIGINAL `word` with the same `i`. When the replacement is longer than
// pattern3, `i` can walk past word.size() and read one byte off the heap
// copy of the suggestion candidate.
//
// To take THIS branch we need a .aff with CHECKCOMPOUNDPATTERN entries whose
// replacement (third field, in the three-field "a/f b/f c" form) is longer
// than the pattern (pattern3), plus a COMPOUNDFLAG so the first-word lookup
// succeeds and execution goes deeper. We keep the reference harness's exact
// byte-to-API mapping for the PoC: data[0] = word length, the word, then the
// rest split into aff/dic halves. We SPLICE our CHECKCOMPOUNDPATTERN +
// COMPOUNDFLAG scaffold into the aff while preserving the original aff/dic
// bytes so the recorded PoC still drives the same deep path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // --- reference byte-to-API mapping (keep EXACT for PoC validity) ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::string affbytes(data, affsize);
    size_t dicsize = size - affsize;
    std::string dicbytes(data + affsize, dicsize);

    // --- H5 scaffold: prepend CHECKCOMPOUNDPATTERN + COMPOUNDFLAG to aff ---
    // The scaffold makes the library enter the scpd>0 replacement branch of
    // compound_check. The pattern lines below use the three-field form where
    // the replacement (third field) is LONGER than the pattern3 (first field),
    // which is the controlling relation for this bug. We expose two bytes of
    // fuzz input to vary the replacement length / content so libFuzzer can
    // widen the gap between pattern3 and the replacement without us clamping.
    unsigned char ctrl0 = (affsize >= 1) ? (unsigned char)data[0] : 0x41;
    unsigned char ctrl1 = (dicsize >= 1) ? (unsigned char)data[affsize] : 0x42;

    // Keep the replacement letters printable-ish and non-newline so the aff
    // parser accepts the lines; the lengths are what matter.
    char a = 'a' + (ctrl0 % 20);           // pattern3 char (short)
    char b = 'a' + (ctrl1 % 20);           // pattern char
    int replen = 1 + (ctrl0 % 8);          // replacement length (0..8 extra)

    std::string replacement;
    for (int k = 0; k < replen; ++k)
        replacement.push_back((char)('a' + ((ctrl1 + k) % 20)));

    std::string scaffold;
    scaffold += "COMPOUNDFLAG A\n";
    scaffold += "COMPOUNDMIN 1\n";
    scaffold += "CHECKCOMPOUNDPATTERN 2\n";
    // Form: "endchars/flag beginchars/flag replacement"
    // pattern3 = first field (short), replacement = third field (long).
    scaffold += "CHECKCOMPOUNDPATTERN ";
    scaffold.push_back(a);
    scaffold += " ";
    scaffold.push_back(b);
    scaffold += " ";
    scaffold += replacement;
    scaffold += "\n";
    // A second, even longer replacement to push i further past word.size().
    scaffold += "CHECKCOMPOUNDPATTERN ";
    scaffold.push_back(a);
    scaffold.push_back(a);
    scaffold += " ";
    scaffold.push_back(b);
    scaffold += " ";
    scaffold += replacement;
    scaffold += replacement;
    scaffold += "\n";

    std::string aff = scaffold + affbytes;

    // Make sure the dic has stems carrying the COMPOUNDFLAG 'A' so the
    // first-word lookup inside compound_check succeeds and we reach the
    // replacement branch. Preserve the original dic bytes after our seed.
    std::string dic;
    dic += "4\n";
    dic += "abc/A\n";
    dic.push_back(a);
    dic.push_back(b);
    dic.push_back('c');
    dic += "/A\n";
    dic.push_back(a);
    dic += "/A\n";
    dic.push_back(b);
    dic += "/A\n";
    dic += dicbytes;

    std::ofstream affs("/tmp/test.aff",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    affs.write(aff.data(), aff.size());
    affs.close();

    std::ofstream dics("/tmp/test.dic",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dics.write(dic.data(), dic.size());
    dics.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the same deep path as the PoC: spell then suggest. suggest() is
    // where cpdsuggest==1 feeds candidate strings into compound_check's
    // replacement branch.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
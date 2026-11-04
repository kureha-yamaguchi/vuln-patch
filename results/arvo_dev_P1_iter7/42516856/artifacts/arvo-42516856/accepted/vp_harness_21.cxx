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

// H5: AffixMgr::compound_check CHECKCOMPOUNDPATTERN replacement branch (scpd>0).
//
// We keep the reference harness's byte-to-API mapping EXACTLY for the main
// input so the recorded PoC stays a valid seed:
//   data[0]       = wordlen
//   next wordlen  = word
//   remaining     = split in half -> aff, dic
//
// The only divergence: when the aff half does NOT already mention
// CHECKCOMPOUNDPATTERN, we PREPEND a fuzz-shaped CHECKCOMPOUNDPATTERN block
// (plus COMPOUNDFLAG scaffold) so the fuzzer starts inside the right dialect
// and drives compound_check through the st.replace()/recomputed-len branch.
// The pattern replacement is deliberately made LONGER than pattern3 so that
// the index `i` can exceed the original word.size().

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char *p = reinterpret_cast<const char *>(data);

    // ---- identical carve to the reference harness ----
    int wordlen = p[0];
    ++p;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::string affbody(p, affsize);
    std::string dicbody(p + affsize, size - affsize);

    // ---- splice the H5 dialect in front of the fuzz-owned aff half ----
    // Only inject when the fuzz bytes didn't already pick this dialect, so the
    // PoC's own aff (if it contains CHECKCOMPOUNDPATTERN) is passed through
    // untouched and still reproduces, while plain inputs get steered here.
    std::string aff;
    if (affbody.find("CHECKCOMPOUNDPATTERN") == std::string::npos) {
        // Derive the pattern fields from fuzz bytes so libFuzzer can vary them,
        // but guarantee replacement is longer than pattern3.
        unsigned char b0 = (unsigned char)(affbody.empty() ? 0 : affbody[0]);
        unsigned char b1 = (unsigned char)(affbody.size() > 1 ? affbody[1] : 0);

        // short pattern3 ("a"), then a replacement longer than it.
        std::string a(1 + (b0 & 3), 'a');   // first word tail (pattern3 side)
        std::string b(1, 'b');              // second word head
        std::string repl(2 + (b1 & 7), 'c');// replacement -> len grows, cmax may exceed word.size()

        aff += "SET ISO8859-1\n";
        aff += "COMPOUNDFLAG X\n";
        aff += "COMPOUNDMIN 1\n";
        aff += "CHECKCOMPOUNDPATTERN 1\n";
        // three-field form: `a/f b/f c` where c is the (long) replacement.
        aff += a + " " + b + " " + repl + "\n";
        aff += affbody;

        // Make sure the dic has stems carrying the compound flag so the
        // first-word lookup succeeds and execution goes deep into the
        // replacement branch.
        std::string dic;
        dic += "3\n";
        dic += a + "/X\n";
        dic += b + "/X\n";
        dic += (word.empty() ? std::string("ab") : word) + "/X\n";
        dic += dicbody;
        dicbody.swap(dic);
    } else {
        aff.swap(affbody);
    }

    std::ofstream afff("/tmp/test.aff",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    afff.write(aff.data(), aff.size());
    afff.close();

    std::ofstream dicf("/tmp/test.dic",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dicf.write(dicbody.data(), dicbody.size());
    dicf.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Same anchor as the reference harness: spell then suggest. suggest() is
    // the path that drives SuggestMgr -> checkword(cpdsuggest=1) ->
    // compound_check through the replacement branch.
    if (!dict.spell(word))
        dict.suggest(word);

    // Explore additional routes into the region on the same parsed state:
    // suggest() with a trailing dot (abbv path) and an uppercased variant,
    // plus a stem/analyze pass which reaches compound_check_morph siblings.
    {
        std::string w2 = word;
        w2.push_back('.');
        dict.suggest(w2);
    }
    {
        std::string w3 = word;
        for (size_t i = 0; i < w3.size(); ++i)
            if (w3[i] >= 'a' && w3[i] <= 'z')
                w3[i] = (char)(w3[i] - 'a' + 'A');
        if (!dict.spell(w3))
            dict.suggest(w3);
    }
    dict.analyze(word);
    dict.stem(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
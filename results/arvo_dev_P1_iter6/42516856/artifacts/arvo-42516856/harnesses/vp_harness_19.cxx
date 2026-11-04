/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

// H6: drive the PoC bytes into AffixMgr::compound_check_morph via the
// morphological analysis entry points (analyze / stem). These are a DIFFERENT
// route into the same compound-split region than suggest(); the morph twin
// mirrors the same i/cmin/cmax loop and CHECKCOMPOUNDPATTERN / triple-letter
// word indexing, and no accepted harness reaches compound_check_morph.
//
// We keep the reference harness's exact byte-to-API mapping (first byte = word
// length, remainder split in half into .aff / .dic) so the recorded PoC stays a
// valid seed. We then diverge by exercising analyze() and stem() FIRST, before
// any suggest(), so the morphological path runs on the PoC bytes and the
// fuzzer explores from the morph region rather than re-finding the suggest crash.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* idata, size_t isize) {
    const char* data = reinterpret_cast<const char*>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    // use first byte as len of following word to feed into the spell checking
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

    // take the rest and split into two, to make aff and dic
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

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE FIRST: morphological analysis path.
    // analyze() -> HunspellImpl::analyze -> ... -> AffixMgr::compound_check_morph,
    // which mirrors compound_check's unchecked word[i]/word[i+1]/pattern3 indexing
    // but is reached through an entirely different public entry point than suggest.
    // Driving the PoC's compound-triggering .aff/.dic + word through here exercises
    // the morph twin of the vulnerable loop before any suggest() call runs.
    {
        std::vector<std::string> morph = dict.analyze(word);

        // stem() is the sibling morph entry point; it also walks the compound
        // split machinery. Feed the analysis results back through stem to drive
        // re-entrant compound splitting on morph-shaped candidate strings.
        std::vector<std::string> st = dict.stem(word);
        for (size_t j = 0; j < st.size() && j < 8; ++j) {
            // re-entrant morph: run analyze/stem on each stem result so the
            // morph compound loop sees derived words whose length no longer
            // matches what cmin/cmax expect.
            dict.analyze(st[j]);
            dict.stem(st[j]);
        }
        for (size_t j = 0; j < morph.size() && j < 8; ++j) {
            dict.stem(morph[j]);
        }
    }

    // Keep the reference harness's own behaviour afterwards so the PoC remains a
    // valid seed, but only reach suggest() when spell() says the word is wrong,
    // exactly as the reference harness does.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
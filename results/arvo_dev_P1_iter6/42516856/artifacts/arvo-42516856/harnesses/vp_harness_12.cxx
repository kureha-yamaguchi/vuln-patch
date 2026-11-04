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

// H6: drive the MORPHOLOGICAL path (analyze/stem) into
// AffixMgr::compound_check_morph, the morphological twin of
// AffixMgr::compound_check, which mirrors the same i / cmin / cmax loop and
// CHECKCOMPOUNDPATTERN / triple-letter word indexing.
//
// To reach compound_check_morph we must go through HunspellImpl::analyze /
// stem (not suggest, not spell) and we must prime the .aff file so that the
// morphological compound machinery actually runs. We also build the aff
// container ourselves: we splice fuzzer-controlled compound-governing lines
// (COMPOUNDMIN, CHECKCOMPOUNDPATTERN, CHECKCOMPOUNDTRIPLE, COMPOUNDFLAG)
// from the fuzz bytes, so the fuzzer starts inside the morphological-compound
// dialect instead of having to discover it.
//
// The reference harness's byte-to-API mapping is preserved for the PoC: first
// byte = word length, then the word, then the remaining bytes split in half
// into aff and dic. We only PREPEND fixed morphological-compound aff header
// lines so analyze()/stem() take the compound_check_morph branch. The fuzzed
// aff bytes still land verbatim after our header, keeping the PoC valid.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbytes = data;
    const char* dicbytes = data + affsize;

    // Carve a COMPOUNDMIN value from the first fuzzed aff byte so the fuzzer
    // owns cpdmin -> cmin/cmax (do not clamp it to a "safe" value; the whole
    // point is to let it drift relative to word.size()).
    int cpdmin = 1;
    if (affsize >= 1) {
        cpdmin = (unsigned char)affbytes[0] % 10;
        if (cpdmin < 1)
            cpdmin = 1;
    }

    // Build the aff container. We emit a morphological-compound dialect
    // header, then splice the fuzzer's aff bytes after it. The MAP/compound
    // lines and morphological flags make get_compound() true and route
    // analyze()/stem() into compound_check_morph.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "TRY esianrtolcdugmphbyfvkwzESIANRTOLCDUGMPHBYFVKWZ'\n";
    {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "COMPOUNDMIN %d\n", cpdmin);
        aff += buf;
    }
    // compound flags so get_compound() returns true and the morph path runs
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDBEGIN B\n";
    aff += "COMPOUNDMIDDLE C\n";
    aff += "COMPOUNDEND D\n";
    aff += "ONLYINCOMPOUND E\n";
    aff += "CHECKCOMPOUNDTRIPLE\n";
    aff += "SIMPLIFIEDTRIPLE\n";
    aff += "CHECKCOMPOUNDREP\n";
    aff += "CHECKCOMPOUNDCASE\n";

    // CHECKCOMPOUNDPATTERN entries whose lengths are carved from fuzz bytes:
    // pattern3 longer than pattern/pattern2 lets the replacement grow st and
    // push i past word.size() inside compound_check_morph as well.
    {
        // pick a couple of short pattern strings derived from fuzz bytes
        auto pick = [&](size_t off, int n) -> std::string {
            std::string s;
            for (int k = 0; k < n && (off + (size_t)k) < affsize; ++k) {
                char c = affbytes[off + k];
                // keep to printable-ish letters to avoid whitespace splitting
                if (c >= 'a' && c <= 'z') s += c;
                else s += (char)('a' + ((unsigned char)c % 26));
            }
            if (s.empty()) s = "a";
            return s;
        };
        std::string p1 = pick(1, 2);
        std::string p2 = pick(3, 2);
        std::string p3 = pick(5, 3); // intentionally can be longer
        aff += "CHECKCOMPOUNDPATTERN 2\n";
        aff += "CHECKCOMPOUNDPATTERN " + p1 + " " + p2 + "\n";
        aff += "CHECKCOMPOUNDPATTERN " + p3 + " " + p1 + " " + p2 + "\n";
    }

    // splice the fuzzer's raw aff bytes after our header
    aff.append(affbytes, affsize);

    // Build the dic container. Prepend a couple of stems carrying the compound
    // flags plus morphological fields (st:/po:) so the first-part lookup
    // succeeds and compound_check_morph is actually entered, then append the
    // fuzzer's dic bytes verbatim.
    std::string dic;
    dic += "6\n";
    dic += "abc/ABCDE\tst:abc po:noun\n";
    dic += "abcd/ABCDE\tst:abcd po:noun\n";
    dic += "xyz/ABCDE\tst:xyz po:verb\n";
    dic += "aa/ABCDE\tst:aa\n";
    dic += "bb/ABCDE\tst:bb\n";
    dic += "cc/ABCDE\tst:cc\n";
    dic.append(dicbytes, dicsize);

    std::ofstream afff("/tmp/test.aff",
        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    afff.write(aff.data(), aff.size());
    afff.close();

    std::ofstream dicf("/tmp/test.dic",
        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dicf.write(dic.data(), dic.size());
    dicf.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: morphological analysis (analyze/stem) rather than
    // suggest/spell. These drive the same compound machinery through
    // compound_check_morph instead of compound_check, exercising the
    // morphological twin of the faulting indexing on the same word bytes.
    std::vector<std::string> morph = dict.analyze(word);
    (void)morph;

    std::vector<std::string> stems = dict.stem(word);
    (void)stems;

    // Also drive the stems-of-analysis overload if any analysis came back,
    // keeping the input flowing through the morphological compound path.
    if (!morph.empty()) {
        std::vector<std::string> s2 = dict.stem(morph);
        (void)s2;
    }

    // Re-run with the word suffixed by a separator to shift lengths relative
    // to cpdmin/pattern positions along the morphological path.
    {
        std::string w2 = word;
        w2.push_back('.');
        std::vector<std::string> m2 = dict.analyze(w2);
        (void)m2;
        std::vector<std::string> st2 = dict.stem(w2);
        (void)st2;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
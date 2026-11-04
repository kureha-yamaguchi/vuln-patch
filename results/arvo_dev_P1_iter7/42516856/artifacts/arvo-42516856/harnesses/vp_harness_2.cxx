#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// H3: drive the cpdsuggest==1 pass of SuggestMgr::suggest so the edit-distance
// generators (forgotchar/extrachar/movechar/longswapchar/badcharkey) feed
// candidate strings of DIFFERING lengths (len-1, len+1, ...) into
// AffixMgr::compound_check. We build a compound-enabling .aff dialect here so
// the fuzzer starts inside the right branch; the word length byte (data[0]) and
// the COMPOUNDMIN value are given to the fuzzer in full range so len-vs-size and
// cmax-vs-size assumptions get violated at the boundary.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // --- carve controlling fields, same bytes->word mapping as reference ---
    // first byte: length of the word (give full range; do not clamp)
    int wordlen = (signed char)data[0];
    const uint8_t *p = data + 1;
    size_t rem = size - 1;

    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > rem)
        return 0;

    std::string word((const char *)p, (size_t)wordlen);
    p += wordlen;
    rem -= wordlen;

    // second controlling field: COMPOUNDMIN value, full byte range (0..255)
    // (COMPOUNDMIN <= 0 or odd values push cmax toward/over word.size()).
    unsigned cpdmin_byte = 0;
    if (rem >= 1) {
        cpdmin_byte = p[0];
        ++p;
        --rem;
    }
    int cpdmin = (int)(cpdmin_byte % 11);  // 0..10, includes 0 (dangerous)

    // Remaining bytes split into aff-extra and dic-extra payloads, so the
    // fuzzer can grow CHECKCOMPOUNDPATTERN / dic stems that change candidate
    // length semantics.
    size_t affextra = rem / 2;
    std::string affpayload((const char *)p, affextra);
    std::string dicpayload((const char *)(p + affextra), rem - affextra);

    // --- build the .aff: compound-enabling dialect ---
    // COMPOUNDFLAG lets lookup() succeed for a stem inside compound_check.
    // A small / fuzzer-controlled COMPOUNDMIN drives cmin/cmax near word.size().
    // CHECKCOMPOUNDPATTERN with a replacement makes len/cmax be recomputed from
    // the rewritten st while i still indexes the original word (sibling path).
    std::ostringstream aff;
    aff << "SET UTF-8\n";
    aff << "COMPOUNDMIN " << cpdmin << "\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "COMPOUNDBEGIN B\n";
    aff << "COMPOUNDEND C\n";
    aff << "ONLYMAXDIFF 1\n";
    aff << "MAXCPDSUGS 9\n";
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "SIMPLIFIEDTRIPLE\n";
    aff << "CHECKCOMPOUNDCASE\n";
    aff << "CHECKCOMPOUNDREP\n";
    aff << "CHECKCOMPOUNDPATTERN 2\n";
    aff << "CHECKCOMPOUNDPATTERN a bc d\n";   // replacement longer than pattern3
    aff << "CHECKCOMPOUNDPATTERN xy z q\n";
    aff << "REP 1\n";
    aff << "REP a ab\n";
    // Append the fuzzer-grown aff payload so mutations can introduce more
    // pattern/map/rep lines of varying lengths.
    aff << affpayload;
    aff << "\n";

    // --- build the .dic: stems carrying the compound flags so first-word
    // lookup succeeds and execution descends into compound_check. ---
    std::ostringstream dic;
    dic << "6\n";
    dic << "ab/A\n";
    dic << "abc/AB\n";
    dic << "bcd/AC\n";
    dic << "xyz/A\n";
    dic << "q/AC\n";
    dic << "aa/ABC\n";
    dic << dicpayload;
    dic << "\n";

    {
        std::ofstream af("/tmp/h3.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        af << aff.str();
        af.close();
        std::ofstream df("/tmp/h3.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        df << dic.str();
        df.close();
    }

    Hunspell dict("/tmp/h3.aff", "/tmp/h3.dic");

    // NEW ROUTE first: analyze() is a public entry point not called by the
    // accepted set; it drives the same cleaned word through the morph/analysis
    // path (compound_check_morph twin and deeper AffixMgr indexing). On the
    // fixed build this runs before the anchored call and lets the fuzzer
    // explore from here.
    std::vector<std::string> analysis = dict.analyze(word);
    (void)analysis;

    std::vector<std::string> stems = dict.stem(word);
    (void)stems;

    // ANCHOR: reproduce the original route. spell() failing forces suggest(),
    // and when the non-compound pass yields nothing the cpdsuggest==1 pass runs
    // every edit-distance generator -> testsug -> checkword -> compound_check
    // with candidate strings of varying lengths (H3).
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);
        (void)sug;
    }

    return 0;
}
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

// H4 route: drive the same parsed dictionary state through the SPELLML
// simplified-XML entry point and the analyze/stem morphological twin, which
// re-construct the candidate word through a different string path than the
// plain suggest() route that the accepted harnesses already walked.
// REP/MAP tables (spliced into the .aff) make replchars/mapchars feed
// substituted substrings into checkword -> compound_check.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *raw, size_t rawsize) {
    if (rawsize < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(raw);
    size_t size = rawsize;

    // ---- byte-to-API mapping identical to the reference harness ----
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split remainder into aff and dic exactly like the reference harness
    size_t affsize = size / 2;
    std::string affbody(data, affsize);
    size_t dicsize = size - affsize;
    std::string dicbody(data + affsize, dicsize);

    // ---- build the aff/dic container; splice fuzz bytes into REP/MAP/compound
    // scaffolding so the REP/MAP + compounding dialect is reachable from byte 0
    // instead of needing the fuzzer to discover the headers. We append, not
    // replace, the fuzz-owned aff body, so the recorded PoC's own aff content
    // is still present and the anchored crash is still reachable. ----
    {
        std::string aff;
        // compounding knobs that drive cmin/cmax (root cause controls)
        aff += "COMPOUNDMIN 1\n";
        aff += "COMPOUNDFLAG A\n";
        // a REP and a MAP entry so replchars/mapchars rewrite candidates
        aff += "REP 1\n";
        aff += "REP a b\n";
        aff += "MAP 1\n";
        aff += "MAP ab\n";
        // then the fuzz-owned aff body verbatim (keeps PoC semantics)
        aff += affbody;

        std::ofstream affs("/tmp/test.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        affs.write(aff.data(), (std::streamsize)aff.size());
        affs.close();

        std::string dic;
        // minimal valid count line, then a stem carrying the compound flag so
        // the first-word lookup can succeed and execution dives into
        // compound_check; then the fuzz-owned dic body.
        dic += "2\n";
        dic += "foo/A\n";
        dic += dicbody;

        std::ofstream dics("/tmp/test.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dics.write(dic.data(), (std::streamsize)dic.size());
        dics.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE 1: SPELLML XML query (HunspellImpl::spellml) ----
    // The XML simplified API re-extracts the word from <word> and dispatches to
    // suggest/analyze, constructing the word through a different string path.
    // This reaches compound_check via a route no accepted harness exercises.
    {
        std::string xml;
        xml += "<?xml version=\"1.0\"?>";
        xml += "<query type=\"suggest\"><word>";
        xml += word;  // fuzz-owned word spliced into the XML body
        xml += "</word></query>";
        // Hunspell::suggest(word) -> suggest_internal detects the SPELL_XML
        // prefix and calls spellml().
        dict.suggest(xml);
    }

    // ---- NEW ROUTE 2: analyze / stem (morphological twin compound_check_morph)
    // These are separate entry points that a fix in the suggest path would not
    // touch; they run setcminmax and the split loop on the same word bytes.
    {
        dict.analyze(word);
        dict.stem(word);
    }

    // ---- ANCHOR: still drive the PoC bytes through the plain path so the
    // recorded crash remains reachable on the vulnerable build (and the whole
    // harness runs to the new routes on the fixed build). ----
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
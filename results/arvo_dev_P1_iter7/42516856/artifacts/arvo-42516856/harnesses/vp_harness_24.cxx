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

// H7: drive the SPELLML XML query path (HunspellImpl::spellml) into
// suggest -> SuggestMgr::suggest -> ... -> AffixMgr::compound_check.
// Keep the reference harness byte-to-API mapping EXACTLY so the recorded
// PoC remains a valid seed, then diverge by also dispatching the same word
// through the simplified XML API, which reconstructs the word via a
// different string path before reaching the vulnerable compound_check.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // use first byte as len of following word (matches reference harness)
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

    // split the rest into aff and dic, as the reference harness does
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

    // --- NEW ROUTE FIRST: SPELLML simplified-API query ---
    // suggest_internal detects a leading "<?xml" (SPELL_XML) and dispatches
    // to HunspellImpl::spellml, which re-extracts <word>...</word> and
    // calls suggest/analyze on it. This is a different string construction
    // reaching compound_check than the plain-word path.
    {
        std::string xml;
        xml.reserve(word.size() + 64);
        xml.append("<?xml?><query type=\"suggest\"><word>");
        xml.append(word);        // fuzz-owned word spliced into the XML field
        xml.append("</word></query>");
        // On the fixed build this returns; on the vulnerable build the
        // candidate reaching compound_check can overflow for the same
        // root-cause reason the PoC exposes.
        dict.suggest(xml);

        // also exercise the analyze dispatch of the XML API
        std::string xml2;
        xml2.reserve(word.size() + 64);
        xml2.append("<?xml?><query type=\"analyze\"><word>");
        xml2.append(word);
        xml2.append("</word></query>");
        dict.suggest(xml2);
    }

    // --- ANCHOR: reproduce the reference harness's own byte-to-API path ---
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
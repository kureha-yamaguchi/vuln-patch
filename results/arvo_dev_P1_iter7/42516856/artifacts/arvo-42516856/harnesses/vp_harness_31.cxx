/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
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

// Build a Hunspell dictionary from the fuzz-provided aff/dic bytes, then
// drive the carved word into the compound_check region through the
// SPELLML XML query path (a public-API route no accepted harness uses):
// Hunspell::suggest("<?xml ...><query...><word>WORD</word>...</query>").
// This reaches HunspellImpl::spellml -> suggest/analyze, where the word
// reaching compound_check is re-extracted from the <word> element through
// a different string construction than the direct-word path — exactly the
// stale/short-string assumption the root cause describes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's bytes-to-API mapping: first byte = word length.
    int wordlen = static_cast<int>(static_cast<signed char>(data[0]));
    const uint8_t *p = data + 1;
    size_t rem = size - 1;

    if (wordlen < 0 || static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // Split the remainder into aff and dic (same as the reference harness).
    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(reinterpret_cast<const char*>(p), affsize);
    }
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(reinterpret_cast<const char*>(p + affsize), dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Scrub bytes that would break the XML structure of the <word> element.
    // We keep the fuzzer in control of the word content/length (continuation
    // bytes, oddity) while ensuring spellml actually parses the element and
    // dispatches into the suggest/analyze region.
    std::string xmlword;
    xmlword.reserve(word.size());
    for (unsigned char c : word) {
        if (c == '<' || c == '>' || c == '&')
            continue;  // would terminate/confuse the tag; drop it
        xmlword.push_back(static_cast<char>(c));
    }

    // NEW ROUTE: SPELLML suggestion query through the public suggest() API.
    // The literal must begin with the SPELL_XML magic ("<?xml") that
    // suggest_internal matches before dispatching to spellml().
    {
        std::string query =
            "<?xml?><query type=\"suggest\"><word>" + xmlword + "</word></query>";
        std::vector<std::string> out = dict.suggest(query);
        (void)out;
    }

    // Second XML route: analysis query, which flows into the morphological
    // twin of the compound-check region via a different string construction.
    {
        std::string query =
            "<?xml?><query type=\"analyze\"><word>" + xmlword + "</word></query>";
        std::vector<std::string> out = dict.analyze(query);
        (void)out;
    }

    // Finally also drive the raw carved word directly (anchor) so the
    // recorded PoC still reaches the original region on the vulnerable build,
    // keeping it a valid seed, while the XML routes above explore new ground.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
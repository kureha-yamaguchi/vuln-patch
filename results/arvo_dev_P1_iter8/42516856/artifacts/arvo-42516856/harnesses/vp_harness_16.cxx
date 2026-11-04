#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <vector>

#include <hunspell/hunspell.hxx>

// Build the aff/dic container once per input, and drive the fuzzed word
// through the SPELL_XML simplified-API branch of suggest_internal
// (HunspellImpl::spellml and its offset arithmetic on parsed positions)
// -- a public route into the same region that no accepted harness takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's bytes->API mapping for the main word.
    const uint8_t *p = data;
    size_t remaining = size;

    int wordlen = p[0];
    ++p;
    --remaining;
    if ((size_t)wordlen > remaining)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), (size_t)wordlen);
    p += wordlen;
    remaining -= wordlen;

    // Split the rest into aff and dic, exactly as the reference harness does,
    // so the recorded PoC remains a valid seed.
    size_t affsize = remaining / 2;
    size_t dicsize = remaining - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        if (affsize)
            aff.write(reinterpret_cast<const char*>(p), affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        if (dicsize)
            dic.write(reinterpret_cast<const char*>(p + affsize), dicsize);
        dic.close();
    }

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // ---- NEW ROUTE 1: SPELL_XML simplified API path ----
        // suggest_internal routes any word that begins with the XML magic
        // ("<?xml") into HunspellImpl::spellml, which performs find/erase/
        // substr offset arithmetic on parsed positions assumed in-bounds --
        // the same unchecked-index root cause as TextParser::change_token.
        // We emit the fixed magic/header here and splice the fuzzed word into
        // the field that drives that arithmetic, so the fuzzer starts inside
        // the right dialect.
        {
            // The library checks word.compare(0, sizeof(SPELL_XML)-3, SPELL_XML...).
            // SPELL_XML is the "<?xml" marker. Build a document whose word
            // payload is the fuzzed bytes, so position arithmetic over the
            // parsed tokens is driven by attacker-controlled lengths.
            std::string xml;
            xml.reserve(word.size() + 128);
            xml.append("<?xml?>");
            xml.append("<query type=\"analyze\">");
            xml.append("<word>");
            xml.append(word);        // fuzzer owns this inner token
            xml.append("</word>");
            // Deliberately leave some malformed / short closings so the
            // parser's offset math can run off boundaries; do not clamp.
            xml.append("<word>");
            xml.append(word);
            // truncated tail: no closing tag -- stresses find/erase offsets
            try {
                dict.suggest(xml);
            } catch (...) {
                return 0;
            }
        }

        // A second XML shape: empty inner token plus trailing text, exercising
        // a different branch of the position arithmetic.
        {
            std::string xml2;
            xml2.append("<?xml?>");
            xml2.append("<query type=\"generate\"><word></word>");
            xml2.append(word);   // stray payload after the recognized token
            try {
                dict.suggest(xml2);
            } catch (...) {
                return 0;
            }
        }

        // ---- ANCHOR: the original PoC's own suggest path ----
        // Reproduce the reference harness's deeper drive so the recorded PoC
        // reaches the compound_check region unchanged.
        try {
            if (!dict.spell(word))
                dict.suggest(word);
        } catch (...) {
            return 0;
        }

        // Also push a '.' abbreviation variant of the same word through
        // suggest -- a distinct candidate length into the same mutator chain.
        try {
            std::string wdot(word);
            wdot.push_back('.');
            dict.suggest(wdot);
        } catch (...) {
            return 0;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Build the aff/dic files once-ish per input (Hunspell needs real files).
// We keep the reference harness's bytes->API mapping for the main word so the
// recorded PoC remains a valid seed, then DIVERGE by driving the carved word
// through the SPELLML XML dispatch (HunspellImpl::spellml), a different string
// construction route into AffixMgr::compound_check than the plain suggest path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // --- same carving as the reference harness ---
    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]); // first byte: word length
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    // Split remainder into aff and dic halves (same as reference).
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // --- NEW ROUTE: SPELLML XML dispatch ---
    // suggest_internal() checks word.compare(0, sizeof(SPELL_XML)-3, SPELL_XML...)
    // SPELL_XML is "<?xml". Wrap the carved word in a SPELLML <suggest> query so
    // execution enters HunspellImpl::spellml (not exercised by other harnesses),
    // which parses the XML, extracts the inner <word> text through a separate
    // string-construction path, and dispatches to suggest/analyze -> compound_check.
    //
    // We splice the fuzz-owned word bytes directly into the <word> field and
    // give libFuzzer the whole range (no clamping / escaping) so trailing UTF-8
    // continuation fragments and odd lengths reach compound_check's setcminmax
    // and word[i +/- 1] indexing via this alternate route.
    {
        std::string xml;
        xml.reserve(word.size() + 128);
        xml += "<?xml?><query type=\"suggest\"><word>";
        xml += word;                 // raw fuzz bytes carried into the XML body
        xml += "</word></query>";

        // Drive the SPELLML route first (real work before any anchored call).
        std::vector<std::string> xsug = dict.suggest(xml);
        (void)xsug;

        // Also route the raw word through analyze/stem via XML, exercising the
        // compound_check_morph twin through the same alternate string path.
        std::string xmlAnalyze;
        xmlAnalyze.reserve(word.size() + 128);
        xmlAnalyze += "<?xml?><query type=\"analyze\"><word>";
        xmlAnalyze += word;
        xmlAnalyze += "</word></query>";
        std::vector<std::string> xan = dict.suggest(xmlAnalyze);
        (void)xan;
    }

    // --- ANCHOR: reproduce the reference bytes->API mapping afterwards ---
    // On the FIXED build the XML routes above run fully first; on the vulnerable
    // build this anchored path is what reaches the known site, keeping the PoC a
    // valid seed for this harness.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
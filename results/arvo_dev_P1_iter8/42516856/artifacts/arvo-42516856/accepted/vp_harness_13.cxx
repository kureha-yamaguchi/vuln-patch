#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *udata, size_t size) {
    const char* data = reinterpret_cast<const char*>(udata);

    if (size < 1)
        return 0;

    // --- EXACT reference byte-to-API mapping (preserves the recorded PoC) ---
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

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    try {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    } catch (...) {
        return 0;
    }

    static Hunspell* dict = nullptr;
    // The dictionary content changes per input, so we must re-create it.
    // Construct fresh each call (matching reference semantics); guard throws.
    try {
        dict = new Hunspell("/tmp/test.aff", "/tmp/test.dic");
    } catch (...) {
        return 0;
    }

    // --- ANCHOR: identical to reference so the PoC still reaches compound_check ---
    try {
        if (!dict->spell(word))
            dict->suggest(word);
    } catch (...) {
        delete dict;
        return 0;
    }

    // --- NEW ROUTE 1: SPELL_XML simplified API path (reaches HunspellImpl::spellml) ---
    // suggest_internal routes words beginning with the XML magic into spellml,
    // a distinct public-API path no accepted harness exercises.
    try {
        // Build an XML query around the fuzzed word. The simplified API magic
        // prefix is "<?xml". Splice the fuzzed word into the query body so
        // the fuzzer can steer the XML parser offsets.
        std::string xmlq;
        xmlq.reserve(word.size() + 64);
        xmlq.append("<?xml?><query type='suggest'><word>");
        xmlq.append(word);
        xmlq.append("</word></query>");
        // This goes through suggest_internal -> spellml -> get_word2/check_xml_par.
        dict->suggest(xmlq);
    } catch (...) {
        delete dict;
        return 0;
    }

    // --- NEW ROUTE 2: generate() public entry point (not in covered list) ---
    // Drives morphological generation over the same fuzzed word, a distinct
    // public API reaching the affix machinery via a different caller.
    try {
        // generate(word, word2): use a second slice of the word as the pattern.
        std::string pattern = word;
        if (pattern.size() > 1)
            pattern = pattern.substr(pattern.size() / 2);
        dict->generate(word, pattern);
    } catch (...) {
        delete dict;
        return 0;
    }

    // --- NEW ROUTE 3: re-entrant suggest through a compound-shaped candidate ---
    // Re-drive the parsed dictionary state with a doubled word to push the
    // twowords / compound cycle (cpdsuggest==1) over a short/degenerate split,
    // exercising SuggestMgr::twowords -> checkword -> compound_check boundary.
    try {
        if (!word.empty()) {
            std::string twd = word + word;            // force a compound-split candidate
            if (!dict->spell(twd))
                dict->suggest(twd);

            // also a candidate shorter by one, which pushes cmax near the
            // length boundary (the controlling field for the index assumption)
            std::string shortw = word;
            if (!shortw.empty())
                shortw.pop_back();
            if (!shortw.empty()) {
                if (!dict->spell(shortw))
                    dict->suggest(shortw);
            }
        }
    } catch (...) {
        delete dict;
        return 0;
    }

    delete dict;
    dict = nullptr;
    return 0;
}
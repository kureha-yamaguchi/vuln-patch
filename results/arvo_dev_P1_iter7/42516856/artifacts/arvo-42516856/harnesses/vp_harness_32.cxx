/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Build a SPELLML <?xml ...> envelope carrying the fuzz word, so that
// HunspellImpl::suggest_internal dispatches to HunspellImpl::spellml(), which
// re-extracts the word from <word>...</word> and feeds it back into the
// suggest / analyze machinery (and thence AffixMgr::compound_check) through a
// different string-construction path than the plain-word route the PoC uses.
static std::string make_spellml(const std::string& type, const std::string& word) {
    // The simplified API recognises inputs beginning with "<?xml".
    std::string x;
    x += "<?xml?>";
    x += "<query type=\"";
    x += type;
    x += "\">";
    x += "<word>";
    x += word;   // raw fuzz bytes inside the <word> element
    x += "</word>";
    x += "</query>";
    return x;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's bytes-to-API mapping so the recorded PoC
    // stays a valid seed: first byte = length of the word, then the word,
    // then the rest split in half into aff/dic.
    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;

    std::ofstream aff("/tmp/test.aff",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(p, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(p + affsize, dicsize);
    dic.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE: SPELLML XML-dialect entry into the suggest region ----
    // This drives the fuzz word into compound_check via HunspellImpl::spellml,
    // a public entry point no accepted harness exercises.  The word reaching
    // the region comes from XML re-extraction, which can carry trailing UTF-8
    // fragments / unexpected lengths -- the same cmax-vs-size assumption.

    // A SPELLML "suggest" query.
    std::string xml_suggest = make_spellml("suggest", word);
    std::vector<std::string> via_xml = dict.suggest(xml_suggest);

    // A SPELLML "analyze" query drives the morphological twin
    // (compound_check_morph) through the same XML extraction path.
    std::string xml_analyze = make_spellml("analyze", word);
    std::vector<std::string> xml_morph = dict.suggest(xml_analyze);
    (void)xml_morph;

    // A SPELLML "spell" query dispatches to the spell/checkword path with a
    // word extracted from XML rather than from the clean input word.
    std::string xml_spell = make_spellml("spell", word);
    std::vector<std::string> xml_spelled = dict.suggest(xml_spell);
    (void)xml_spelled;

    // ---- Metamorphic oracle ----
    // The SPELLML "suggest" query with <word>W</word> must yield the same set
    // of suggestions as suggest(W) directly, for any correct implementation:
    // the XML wrapper is only a transport, it must not change the answer for a
    // word that contains no XML metacharacters.  Only compare when the word is
    // free of '<', '>', '&' and NUL (so the XML carries it verbatim) and the
    // library accepted it.
    bool xml_safe = !word.empty();
    for (size_t k = 0; k < word.size() && xml_safe; ++k) {
        unsigned char c = static_cast<unsigned char>(word[k]);
        if (c == '<' || c == '>' || c == '&' || c == '\0')
            xml_safe = false;
    }

    if (xml_safe) {
        std::vector<std::string> direct = dict.suggest(word);

        // Compare as multisets in a size+content sense.  SPELLML suggest should
        // not fabricate or drop suggestions relative to the direct call.
        if (via_xml.size() != direct.size()) {
            fprintf(stderr,
                    "[oracle:spellml-suggest-size] xml=%zu direct=%zu\n",
                    via_xml.size(), direct.size());
            std::abort();
        } else {
            for (size_t j = 0; j < direct.size(); ++j) {
                bool found = false;
                for (size_t m = 0; m < via_xml.size(); ++m) {
                    if (via_xml[m] == direct[j]) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    fprintf(stderr,
                            "[oracle:spellml-suggest-content] missing suggestion\n");
                    std::abort();
                }
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
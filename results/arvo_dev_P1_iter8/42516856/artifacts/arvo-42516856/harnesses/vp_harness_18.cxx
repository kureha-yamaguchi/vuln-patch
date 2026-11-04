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

// H10: XMLParser::get_word2 — reach the SPELL_XML simplified-API branch of
// HunspellImpl::suggest_internal (word begins with the SPELL_XML magic), which
// routes into spellml() and the XML parsing helpers (get_word2 and friends).
// The find/erase offset arithmetic there makes the same unchecked-index
// assumption as compound_check: it assumes positions derived from tag scanning
// stay in-bounds of the string buffer.
//
// The reference harness writes /tmp/test.aff + /tmp/test.dic and feeds a word
// to spell()/suggest(). We keep its byte->file mapping so the recorded PoC
// remains a valid seed, but we PREFIX the suggested word with the SPELL_XML
// magic so suggest_internal takes the spellml branch, and we splice the fuzzer
// bytes into the XML body (the tags get_word2 scans). We also drive the plain
// word through the normal path first, so on the fixed build the whole harness
// runs and the fuzzer explores both routes.

// SPELL_XML magic string, as used by suggest_internal:
//   word.compare(0, sizeof(SPELL_XML) - 3, SPELL_XML, ...) == 0
// The public hunspell defines this as "<?xml?>" in hunspell.cxx; we reproduce
// the literal prefix here (we do not call the project's macro, only the public
// API). The compare uses sizeof-3 bytes, i.e. the magic without the trailing
// "?>", so "<?xml" is the discriminating prefix.
static const char SPELLXML_MAGIC[] = "<?xml?>";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    // Mirror the reference harness byte layout: first byte = word length.
    int wordlen = static_cast<unsigned char>(p[0]);
    const char* rest = p + 1;
    size_t restsize = size - 1;

    if (static_cast<size_t>(wordlen) > restsize)
        return 0;

    std::string word(rest, wordlen);
    rest += wordlen;
    restsize -= wordlen;

    // split remainder into aff and dic, like the reference harness
    size_t affsize = restsize / 2;
    size_t dicsize = restsize - affsize;

    try {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(rest, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(rest + affsize, dicsize);
        dic.close();
    } catch (...) {
        return 0;
    }

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // ---- Route 1: normal spell/suggest path (anchor, keeps PoC valid) ----
        if (!dict.spell(word))
            dict.suggest(word);

        // ---- Route 2: SPELL_XML simplified-API branch -> spellml -> get_word2 ----
        // Build an XML container in-harness: start with the magic so
        // suggest_internal takes the spellml branch, then splice the fuzzed
        // word bytes verbatim into the tag/body regions that the XML helpers
        // scan with find/erase offset arithmetic. We do NOT sanitize the
        // spliced bytes: the fuzzer owns the tag contents.
        std::string xmlword;
        xmlword.reserve(word.size() + 64);
        xmlword.append(SPELLXML_MAGIC, sizeof(SPELLXML_MAGIC) - 1);

        // Wrap the fuzzed word as a <word> element and let it also appear raw,
        // so unbalanced/degenerate tags reach get_word2's find/erase logic.
        xmlword.append("<text>");
        xmlword.append("<word>");
        xmlword.append(word);
        xmlword.append("</word>");
        // Second element sharing the fuzzed bytes as both open-ish and body,
        // to exercise mismatched/nested tag scanning in the XML helpers.
        xmlword.append("<word>");
        if (!word.empty())
            xmlword.append(word.data(), word.size());
        xmlword.append("</text>");

        dict.suggest(xmlword);

        // ---- Route 2b: XML container whose body IS raw fuzzed bytes ----
        // Minimal magic + raw payload: no well-formed closing tags, so the
        // find() for a close marker can return npos or an offset near the end,
        // stressing the same unchecked-offset assumption.
        std::string xmlraw;
        xmlraw.append(SPELLXML_MAGIC, sizeof(SPELLXML_MAGIC) - 1);
        xmlraw.append("<word>");
        xmlraw.append(reinterpret_cast<const char*>(data),
                      size > 256 ? 256 : size);
        dict.suggest(xmlraw);

        // ---- Route 2c: let the fuzzer-supplied "word" itself be XML ----
        // If the fuzzed word already starts with '<', it may drive the
        // spellml branch directly without our wrapping.
        if (!word.empty() && word[0] == '<') {
            std::string direct;
            direct.append(SPELLXML_MAGIC, sizeof(SPELLXML_MAGIC) - 1);
            direct.append(word);
            dict.suggest(direct);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
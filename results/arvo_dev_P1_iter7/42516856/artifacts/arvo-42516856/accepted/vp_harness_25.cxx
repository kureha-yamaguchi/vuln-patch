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

// Minimal XML escaping so that arbitrary fuzz bytes placed inside <word>...</word>
// do not prematurely break out of the element; the controlling bytes (length,
// trailing UTF-8 continuation bytes, etc.) survive into the re-extracted word
// that spellml() passes back into suggest()/analyze().
static std::string xml_escape(const char* p, size_t n) {
    std::string out;
    out.reserve(n + 16);
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)p[i];
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            default:  out += (char)c; break;
        }
    }
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // --- keep the reference harness byte-to-API mapping exactly ---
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

    // --- NEW ROUTE (H7): drive the same word through the SPELLML XML query API ---
    // suggest_internal() detects the SPELL_XML prefix and dispatches to
    // HunspellImpl::spellml(), which re-extracts the word from <word>...</word>
    // via a different string construction and then calls suggest()/analyze().
    // This reaches spellml (uncovered) and feeds compound_check a word that
    // arrives through a path the SuggestMgr-side fix would not harden.
    {
        std::string escaped = xml_escape(word.data(), word.size());

        // suggest-type SPELLML query -> spellml() -> suggest()
        std::string q_sug =
            "<?xml?><query type=\"suggest\"><word>" + escaped + "</word></query>";
        std::vector<std::string> s1 = dict.suggest(q_sug);

        // analyze-type SPELLML query -> spellml() -> analyze()/stem()
        std::string q_ana =
            "<?xml?><query type=\"analyze\"><word>" + escaped + "</word></query>";
        std::vector<std::string> s2 = dict.analyze(q_ana);

        // generate-type SPELLML query exercises another spellml branch
        std::string q_gen =
            "<?xml?><query type=\"generate\"><word>" + escaped +
            "</word><word>" + escaped + "</word></query>";
        std::vector<std::string> s3 = dict.suggest(q_gen);
    }

    // --- anchor: original reference-harness behaviour so the PoC still fires
    //     the known call sequence on the vulnerable build ---
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
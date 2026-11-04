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

// H9-redirect / H1+H6+H7 route:
//   The targeted parallel site XMLParser::get_word2 lives in libparsers whose
//   header (hunspell/xmlparser.hxx) is NOT on this project's include path, so it
//   cannot be called.  Instead we exercise the SAME root cause (compound_check
//   indexing `word[i]` past word.size() when cmax >= word.size()) along routes
//   that no accepted harness has walked:
//
//     * Hunspell::spell(word)      -> HunspellImpl::checkword(is_sug=0)
//                                   -> AffixMgr::compound_check   (H1, words==NULL
//                                      path, a DIFFERENT innermost caller than the
//                                      PoC's SuggestMgr::checkword/is_sug=1 chain)
//     * Hunspell::analyze / stem   -> AffixMgr::compound_check_morph (H6, the
//                                      morphological twin with the same setcminmax
//                                      and split-loop)
//     * a hand-built SPELLML <?xml?> query fed to suggest()  -> HunspellImpl::spellml
//                                      -> suggest/analyze (H7, word reaches
//                                      compound_check through a distinct string
//                                      construction).
//
// We build the XML container ourselves (fixed magic prefix) and splice the fuzz
// word into the <word> field, so the fuzzer starts inside the SPELLML dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // --- carve inputs exactly as the reference harness does ---
    int wordlen = static_cast<signed char>(data[0]);   // same byte->len mapping
    const char* p = reinterpret_cast<const char*>(data) + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(p, static_cast<size_t>(wordlen));
    p += wordlen;
    rem -= wordlen;

    // split remainder into aff and dic, same as the reference harness
    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
    }
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ------------------------------------------------------------------
    // Route A (H6): morphological twin compound_check_morph, via analyze/stem.
    // These run BEFORE the anchored suggest() call so that on the FIXED build,
    // where the suggest-path crash is gone, the fuzzer explores these routes.
    // ------------------------------------------------------------------
    {
        std::vector<std::string> r1 = dict.analyze(word);
        std::vector<std::string> r2 = dict.stem(word);
        // stem over the analysis output (distinct re-entrant string shapes)
        if (!r1.empty())
            (void)dict.stem(r1);
        (void)r2;
    }

    // ------------------------------------------------------------------
    // Route B (H7): SPELLML query.  Build the <?xml?> container ourselves and
    // splice the fuzz word into the <word> element, so the word reaching
    // compound_check comes through HunspellImpl::spellml's re-extraction
    // instead of a suggest-candidate copy.  spellml dispatches to suggest and
    // analyze internally.
    // ------------------------------------------------------------------
    {
        // Escape a few XML-significant bytes only; leave UTF-8 fragments /
        // trailing continuation bytes intact so the stated assumption can break.
        std::string esc;
        esc.reserve(word.size() + 8);
        for (unsigned char c : word) {
            switch (c) {
                case '<': esc += "&lt;";  break;
                case '>': esc += "&gt;";  break;
                case '&': esc += "&amp;"; break;
                default:  esc += static_cast<char>(c); break;
            }
        }

        const std::string xml_sug =
            "<?xml?><query type=\"suggest\"><word>" + esc + "</word></query>";
        std::vector<std::string> s1 = dict.suggest(xml_sug);
        (void)s1;

        const std::string xml_ana =
            "<?xml?><query type=\"analyze\"><word>" + esc + "</word></query>";
        std::vector<std::string> s2 = dict.suggest(xml_ana);
        (void)s2;
    }

    // ------------------------------------------------------------------
    // Route C (H1): spell() -> HunspellImpl::checkword(is_sug=0) -> compound_check
    // with words==NULL.  This is a DIFFERENT innermost caller of compound_check
    // than the PoC (SuggestMgr::checkword / is_sug=1).  A fix applied only in the
    // SuggestMgr suggest path would leave this route overflowing.
    // ------------------------------------------------------------------
    bool ok = dict.spell(word);

    // ------------------------------------------------------------------
    // suffix_suggest: another public entry point into the affix machinery,
    // feeding differently-shaped candidate strings.
    // ------------------------------------------------------------------
    (void)dict.suffix_suggest(word);

    // ------------------------------------------------------------------
    // Finally the plain suggest() anchor (keeps the recorded PoC valid as a
    // seed).  By this point routes A/B/C have already driven the same bytes
    // through compound_check / compound_check_morph along the new paths.
    // ------------------------------------------------------------------
    if (!ok)
        (void)dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
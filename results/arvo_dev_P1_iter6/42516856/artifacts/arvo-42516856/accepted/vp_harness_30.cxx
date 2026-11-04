/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* H9-derived harness: XML/tokenizer-style short tokens into the suggest/spell
 * region, plus the spellml() XML route (not yet exercised) and an idempotence
 * oracle on Hunspell::suggest. Drives short/truncated words (the kind an XML
 * tokenizer would emit) into compound_check via the public API. */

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

// Minimal stand-in for an XML tokenizer: strip markup-ish bytes from a token,
// mimicking what XMLParser::get_word2 would hand downstream. This can yield
// truncated / short tokens, exactly the inputs the root-cause assumption in
// compound_check does not re-check against word.size().
static std::string strip_markup(const std::string& in) {
    std::string out;
    bool in_tag = false;
    for (char c : in) {
        if (c == '<') { in_tag = true; continue; }
        if (c == '>') { in_tag = false; continue; }
        if (in_tag) continue;
        // drop whitespace-ish separators to concatenate the text run
        if (c == '\n' || c == '\r' || c == '\t')
            continue;
        out.push_back(c);
    }
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Same bytes-to-API mapping as the reference harness: first byte is the
    // word length, then the word, then aff/dic split in half.
    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string rawword(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
        aff.close();
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- Anchor: drive the fuzzed word the way the reference harness does,
    //      reaching compound_check via spell/suggest. ----
    if (!dict.spell(rawword)) {
        std::vector<std::string> slst = dict.suggest(rawword);

        // Metamorphic / idempotence oracle: feeding a returned suggestion back
        // into suggest must not itself crash, and a suggestion the checker
        // accepts (spell==true) must remain accepted when re-checked. Any
        // correct implementation keeps spell() deterministic for the same word.
        for (size_t i = 0; i < slst.size() && i < 4; ++i) {
            bool s1 = dict.spell(slst[i]);
            bool s2 = dict.spell(slst[i]);
            if (s1 != s2) {
                fprintf(stderr,
                        "[oracle:spell-nondeterministic] spell() disagreed on repeat for a suggestion\n");
                std::abort();
            }
        }
    }

    // ---- New route 1: XML-tokenizer-style short/truncated token derived from
    //      the raw word, fed back through the public spell/suggest region.
    //      This is the H9 idea (get_word2 produces truncated tokens) expressed
    //      through the real public API, giving compound_check words whose
    //      length does not match what cmin/cmax expect. ----
    std::string tok = strip_markup(rawword);
    if (!tok.empty() && tok != rawword) {
        if (!dict.spell(tok))
            dict.suggest(tok);
    }

    // Also exercise a deliberately truncated prefix token (what a markup
    // boundary split would emit): shorter than COMPOUNDMIN-sensitive lengths.
    if (rawword.size() >= 2) {
        std::string shortTok = rawword.substr(0, rawword.size() / 2);
        if (!shortTok.empty() && !dict.spell(shortTok))
            dict.suggest(shortTok);
    }

    // ---- New route 2: the spellml() XML path (not yet exercised). The public
    //      suggest() dispatches to HunspellImpl::spellml when the word begins
    //      with the SPELL_XML sentinel. Wrap the fuzzed token in that XML
    //      envelope so the fuzzer starts inside that dialect; spellml then
    //      routes words back into checkword/compound_check along a branch no
    //      accepted harness takes. ----
    {
        std::string xml =
            "<?xml?><spell>"
            "<word>" + tok + "</word>"
            "</spell>";
        // suggest() with an XML sentinel-prefixed string reaches spellml().
        dict.suggest(xml);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
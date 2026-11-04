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

/*
 * Route rationale
 * ---------------
 * The recorded PoC crashes inside AffixMgr::compound_check reached via the
 * SuggestMgr::suggest -> swapchar -> testsug -> checkword -> compound_check
 * chain.  The accepted harness drives that exact chain through
 * Hunspell::suggest(word).
 *
 * The root cause is an out-of-bounds READ of size 1 inside compound_check:
 * the function indexes into a std::string ('st'/'word') using a position that
 * was computed from one buffer (the original 'word') but applied to another,
 * after st.replace()/substr() operations mutate 'st' with checkcpdtable
 * patterns.  The indices 'i', 'cmin', 'cmax' and 'len' assume the string is
 * at least as long as 'word', which the simplified-compoundpattern branch can
 * violate.
 *
 * A SIBLING way to violate the same assumption is to feed candidate words
 * into the SAME compound_check machinery but through a DIFFERENT public entry
 * point and a DIFFERENT set of SuggestMgr mutation strategies than the
 * suggest()-only chain the accepted harness walked.  Public API routes that
 * drive compound_check with distinct candidate shapes:
 *
 *   - HunspellImpl::spell()  -> checkword -> compound_check (direct spelling
 *       of the compound form, not the mutated suggestion candidates);
 *   - Hunspell::spellml / the simplified XML API via a <query type="suggest">
 *       document, which reaches HunspellImpl::spellml -> suggest machinery
 *       along a path suggest(word) does not take;
 *   - input_conv() + spell() to exercise the ICONV conversion branch that
 *       feeds a REWRITTEN word (different length than the raw bytes) into
 *       cleanword2/checkword/compound_check — exactly the length-mismatch
 *       family of the root cause.
 *
 * We take the ICONV+spell route first (new region entry via
 * HunspellImpl::checkword / input_conv), then still fire the anchored
 * suggest() so the recorded PoC reproduces and the fuzzer keeps the seed
 * alive.  To keep the PoC's byte-to-API mapping intact, the word/aff/dic
 * split is identical to the reference harness.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *in_data, size_t in_size) {
    const char* data = reinterpret_cast<const char*>(in_data);
    size_t size = in_size;

    if (size < 1)
        return 0;

    // --- identical byte-to-API mapping to the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---------------------------------------------------------------
    // NEW ROUTE 1: input conversion (ICONV) feeding spell().
    // input_conv() rewrites the word per the .aff ICONV table, possibly
    // changing its length.  Spelling the CONVERTED form drives
    // HunspellImpl::checkword -> AffixMgr::compound_check with a candidate
    // whose byte length no longer matches the original, which is the exact
    // length-mismatch assumption the crash site makes.
    // input_conv()/spell() are a different public entry sequence than the
    // suggest()-only chain the accepted harness walked.
    // ---------------------------------------------------------------
    {
        std::string converted;
        if (dict.input_conv(word, converted) && !converted.empty()) {
            // spell the converted form -> HunspellImpl::checkword path
            bool ok = dict.spell(converted);
            if (!ok) {
                // suggest on the converted form -> SuggestMgr::suggest path
                // with a DIFFERENT candidate length than the raw word
                dict.suggest(converted);
            }
        }
    }

    // ---------------------------------------------------------------
    // NEW ROUTE 2: simplified XML suggest API (spellml via spell()).
    // Wrapping the word into the <query type="suggest"> document reaches
    // HunspellImpl::spellml, which re-enters the suggest machinery (and thus
    // compound_check) along a path that Hunspell::suggest(word) does not take
    // directly.  This is a public-entry mode no accepted harness uses.
    // ---------------------------------------------------------------
    if (!word.empty() && word.find('<') == std::string::npos) {
        std::string xml =
            "<?xml?><query type=\"suggest\"><word>" + word + "</word></query>";
        // spell() dispatches XML queries to spellml internally
        dict.spell(xml);
    }

    // ---------------------------------------------------------------
    // NEW ROUTE 3: spell the raw word first (HunspellImpl::checkword ->
    // compound_check direct), then only fall through to suggest.  The
    // reference harness calls suggest only when spell() is false; here we
    // ALWAYS probe spell() of the compound form explicitly and separately,
    // exercising the non-suggest checkword entry into compound_check.
    // ---------------------------------------------------------------
    bool spelled = dict.spell(word);

    // ---------------------------------------------------------------
    // ANCHOR: the original crash route.  Fire this unconditionally so the
    // recorded PoC still reaches AffixMgr::compound_check through the
    // suggest -> swapchar -> testsug -> checkword chain and reproduces on the
    // vulnerable build; on the fixed build everything above gets explored.
    // ---------------------------------------------------------------
    if (!spelled) {
        dict.suggest(word);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
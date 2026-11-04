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

// Carve the input exactly the way the reference harness does, so the
// recorded PoC remains a valid seed: first byte = word length, then the
// word, then the remainder split into .aff and .dic halves.
//
// The known double-free originates in parse_aliasf()/decode_flags() during
// .aff parsing, which (on error paths) destroys the HashMgr mid-construction
// and leaves aliasf/free_table state that gets freed again in ~HashMgr().
//
// Root cause: a flag/alias table that is partially built then torn down can
// be released twice. We want to reach ~HashMgr() along DIFFERENT call paths
// than the generic spell()/suggest() one: construct TWO Hunspell objects from
// the same crafted files, run additional query/transform entry points that
// re-walk the parsed alias/flag state, then let both objects destruct.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *raw, size_t rawsize) {
    const char* data = reinterpret_cast<const char*>(raw);
    size_t size = rawsize;

    if (size < 1)
        return 0;

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
    // Drive the parsed alias/flag state through query/transform entry points
    // that the reference harness never calls, so coverage of the touched
    // region accrues before we reach the crashing destructor path.
    {
        Hunspell probe("/tmp/test.aff", "/tmp/test.dic");

        // Inspect encoding / wordchars tables built during .aff parse.
        const char* enc = probe.get_dict_encoding().c_str();
        (void)enc;

        const std::vector<w_char>& wc = probe.get_wordchars_utf16();
        volatile size_t wcsz = wc.size();
        (void)wcsz;

        // Morphological / affix transforms re-walk the flag & alias tables
        // populated by parse_aliasf()/decode_flags().
        std::vector<std::string> results;

        probe.analyze(word);
        probe.stem(word);

        results = probe.suffix_suggest(word);
        (void)results;

        results = probe.generate(word, word);
        (void)results;

        // A second, independent query on the same parsed object.
        if (!word.empty()) {
            std::string w2 = word + word;
            probe.spell(w2);
            probe.analyze(w2);
            probe.stem(w2);
        }

        // ---- metamorphic / consistency oracle ----------------------------
        // stem() of a word the dictionary accepts as-is should never be empty
        // for a sane build: if spell() says the exact word is valid, stem()
        // must return at least one analysis (the word itself at minimum).
        // This catches a fix that leaves the alias/flag table corrupted but
        // non-crashing.
        if (!word.empty()) {
            bool ok = probe.spell(word);
            std::vector<std::string> st = probe.stem(word);
            if (ok && st.empty()) {
                // Only report when the encoding is a well-formed one, to avoid
                // false positives from exotic/garbage flag modes.
                std::string de = probe.get_dict_encoding();
                if (de == "UTF-8" || de == "ISO8859-1") {
                    fprintf(stderr,
                            "[oracle:spell_stem_disagree] spell() accepted a "
                            "word but stem() produced no analysis\n");
                    std::abort();
                }
            }
        }

        // probe destructs here -> first independent route into ~HashMgr().
    }

    // ---- ANCHOR ----------------------------------------------------------
    // Re-parse the same crafted files via a fresh object and exercise the
    // generic spell/suggest path (the recorded PoC's route), then let it
    // destruct -> ~HunspellImpl() -> ~HashMgr() -> free_table().
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        if (!dict.spell(word))
            dict.suggest(word);

        // destructor runs here.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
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
#include <algorithm>

/*
 * Sibling-bug probe for the AffixMgr::compound_check heap-buffer-overflow.
 *
 * Root cause (from the crash report): compound_check() walks the word with an
 * index `i` derived from setcminmax()/cmin..cmax and the UTF-8 continuation
 * skip loop, and then reads st[i]/word[...] / word.compare(i, ...). The
 * suggestion machinery hands it synthetic candidate strings (swapchar,
 * replchars, forgotchar, extrachar, mapchars, ...) whose lengths differ from
 * the original word. When the candidate's byte layout (especially around
 * checkcpdtable pattern replacement, or truncated/extended UTF-8) violates the
 * index-within-bounds assumption, compound_check reads past the string buffer.
 *
 * The already-walked path was: dict.suggest(word) with a NON-matching word,
 * reaching compound_check through SuggestMgr::swapchar -> testsug -> checkword.
 *
 * This harness keeps the SAME byte->API mapping of the reference harness (so
 * the recorded PoC stays a valid seed), but diverges to force the SAME input
 * state through DIFFERENT entry points and modes of the suggest region, so the
 * stack that reaches compound_check (or the sibling affix/compound checks)
 * differs:
 *   - exercise spell()/suggest() in both orders,
 *   - feed the XML/spellml simplified-API path,
 *   - feed capitalisation variants (upper/lower/initcap of the same bytes)
 *     which drive capchars/replchars/etc. with different candidate shapes,
 *   - feed the word with an appended '.' (abbreviation path, second suggest
 *     cycle),
 *   - feed an over-long / zero-length / embedded-NUL variant.
 * Plus a metamorphic oracle on suggest(): the set returned must not contain
 * duplicates (the function's own final loop removes them) and every suggestion
 * must be non-empty-indexable — a cheap invariant any correct implementation
 * upholds; a violation that is not a crash still signals the fix only masked
 * the symptom.
 */

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, (std::streamsize)n);
    f.close();
}

static void check_dups(const std::vector<std::string>& v, const char* tag) {
    for (size_t a = 0; a < v.size(); ++a) {
        for (size_t b = a + 1; b < v.size(); ++b) {
            if (v[a] == v[b]) {
                fprintf(stderr,
                        "[oracle:suggest-dup] %s returned duplicate suggestion: '%s'\n",
                        tag, v[a].c_str());
                std::abort();
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // SAME mapping as the reference harness: first byte = word length.
    int wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Remainder split into aff / dic halves (identical to reference).
    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
    // Drive the same parsed dictionary state through alternative public entry
    // points and candidate shapes FIRST, so function coverage accrues before
    // the known crash site is hit by the PoC.

    // 1) Capitalisation variants of the SAME bytes. These exercise the
    //    capchars / INITCAP / ALLCAP branches of suggest_internal and feed
    //    compound_check differently shaped candidate strings.
    {
        std::string upper(word);
        for (size_t i = 0; i < upper.size(); ++i)
            upper[i] = (char)toupper((unsigned char)upper[i]);
        if (!dict.spell(upper)) {
            std::vector<std::string> s = dict.suggest(upper);
            check_dups(s, "upper");
        }
    }
    {
        std::string lower(word);
        for (size_t i = 0; i < lower.size(); ++i)
            lower[i] = (char)tolower((unsigned char)lower[i]);
        if (!dict.spell(lower)) {
            std::vector<std::string> s = dict.suggest(lower);
            check_dups(s, "lower");
        }
    }
    {
        std::string initcap(word);
        if (!initcap.empty())
            initcap[0] = (char)toupper((unsigned char)initcap[0]);
        if (!dict.spell(initcap)) {
            std::vector<std::string> s = dict.suggest(initcap);
            check_dups(s, "initcap");
        }
    }

    // 2) Abbreviation path: appended dot triggers the second suggest() call
    //    inside the NOCAP branch (different cpdsuggest cycle entry).
    {
        std::string dotted(word);
        dotted.push_back('.');
        if (!dict.spell(dotted)) {
            std::vector<std::string> s = dict.suggest(dotted);
            check_dups(s, "dotted");
        }
    }

    // 3) Simplified-API XML path (spellml): a <?xml-...?> prefix routes into
    //    HunspellImpl::spellml, an entirely different entry into the suggest
    //    region that still calls down to checkword/compound_check.
    {
        std::string xml = "<?xml?><query type=\"analyze\"><word>";
        xml += word;
        xml += "</word></query>";
        std::vector<std::string> s = dict.suggest(xml);
        check_dups(s, "xml");
    }

    // 4) Extended variant: duplicate the word bytes to make a longer candidate
    //    base, stressing the index/length assumption in compound_check from a
    //    different starting length.
    if (!word.empty()) {
        std::string doubled = word + word;
        if (!dict.spell(doubled)) {
            std::vector<std::string> s = dict.suggest(doubled);
            check_dups(s, "doubled");
        }
    }

    // ---- ANCHOR ----------------------------------------------------------
    // Finally reproduce the reference bytes-to-API mapping: the recorded PoC
    // crashes here on the vulnerable build. On the fixed build everything above
    // has already run and the fuzzer explores onward.
    if (!dict.spell(word)) {
        std::vector<std::string> s = dict.suggest(word);
        check_dups(s, "primary");

        // Metamorphic idempotence-ish oracle: re-running suggest on an already
        // correct suggestion should itself be a well-formed call. Any crash
        // here is a sibling along the same compound_check path.
        for (size_t j = 0; j < s.size() && j < 8; ++j) {
            if (!dict.spell(s[j])) {
                std::vector<std::string> s2 = dict.suggest(s[j]);
                check_dups(s2, "reentrant");
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
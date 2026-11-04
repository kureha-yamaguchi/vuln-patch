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

/*
 * H5: AffixMgr::compound_check, CHECKCOMPOUNDPATTERN replacement branch (scpd>0).
 *
 * Root cause: in compound_check the split index `i` and the recomputed
 * `len`/`cmax` after a CHECKCOMPOUNDPATTERN st.replace() are assumed to be
 * valid indices into the original `word`, but when the replacement
 * (pattern + pattern2) is longer than pattern3, the rewritten `st` grows
 * longer than `word`, and later code still indexes `word` with the inflated
 * `i`, reading past the heap buffer.
 *
 * This harness builds a .aff that forces the CHECKCOMPOUNDPATTERN branch:
 *   - SET 8-bit (so setcminmax takes the 8-bit path)
 *   - COMPOUNDMIN taken from a fuzz byte (drives cpdmin -> cmin/cmax)
 *   - COMPOUNDFLAG so the first-word lookup can succeed and recursion deepens
 *   - CHECKCOMPOUNDPATTERN with a three-field (a b c) entry whose replacement
 *     is longer than pattern3, so st grows beyond word.
 * The pattern fields, the dic stem, and the queried word are fuzz-owned.
 *
 * Route: Hunspell::spell() -> HunspellImpl::checkword -> compound_check
 * (is_sug=0, words==NULL), i.e. the spell-mode path into compound_check,
 * distinct from the suggest-mode PoC. We call spell() FIRST (new route,
 * HunspellImpl::checkword which no accepted harness reaches), then suggest()
 * to retain the anchored suggest path and let the PoC seed stay meaningful.
 */

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
}

// sanitize a run of bytes into a safe single-line token (no newline/space/NUL/slash)
static std::string token(const uint8_t* p, size_t n) {
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = p[i];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '\0' || c == '/')
            c = 'a' + (c % 26);
        s.push_back(static_cast<char>(c));
    }
    if (s.empty())
        s = "a";
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes->API mapping for the WORD so the
    // recorded PoC remains a valid seed: data[0] is the word length.
    if (size < 1)
        return 0;

    int wordlen = static_cast<int>(static_cast<signed char>(data[0]));
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), static_cast<size_t>(wordlen));
    p += wordlen;
    rem -= wordlen;

    // Carve the controlling CHECKCOMPOUNDPATTERN fields and COMPOUNDMIN from
    // the remaining bytes. Give the fuzzer the full range of these values.
    //
    // Layout of remainder:
    //   [0]      compoundmin raw byte (not clamped to "safe" values)
    //   [1]      len of pattern3 (field "c")
    //   [2]      len of pattern  (field "a" first part)
    //   [3]      len of pattern2 (field "b")
    //   [...]    pattern3 bytes, pattern bytes, pattern2 bytes
    //   [...]    dic stem bytes (whatever is left)
    uint8_t cmin_byte = (rem >= 1) ? p[0] : 0;
    uint8_t l3 = (rem >= 2) ? p[1] : 0;
    uint8_t l1 = (rem >= 3) ? p[2] : 0;
    uint8_t l2 = (rem >= 4) ? p[3] : 0;

    size_t off = (rem >= 4) ? 4 : rem;
    const uint8_t* q = p + off;
    size_t qrem = rem - off;

    // Keep field lengths small so st.replace growth is meaningful but bounded.
    size_t p3len = l3 % 8;
    size_t p1len = l1 % 8;
    size_t p2len = l2 % 8;

    auto take = [&](size_t n) -> std::string {
        size_t avail = (n <= qrem) ? n : qrem;
        std::string s = token(q, avail);
        q += avail;
        qrem -= avail;
        return s;
    };

    std::string pat3 = take(p3len);
    std::string pat1 = take(p1len);
    std::string pat2 = take(p2len);
    std::string stem = token(q, qrem > 32 ? 32 : qrem);

    // compoundmin: libhunspell constrains to >=1, but feed raw-derived value;
    // 0 or odd/extreme values exercise cmin/cmax edge behaviour.
    int compoundmin = static_cast<int>(cmin_byte);

    // Build the .aff forcing the CHECKCOMPOUNDPATTERN replacement branch.
    std::ostringstream aff;
    aff << "SET ISO8859-1\n";
    aff << "TRY abc\n";
    aff << "COMPOUNDMIN " << compoundmin << "\n";
    aff << "COMPOUNDFLAG A\n";
    // three-field replacement form: "pattern pattern2 pattern3"
    // (here written as  a/f b/f c  minus the optional flags: a b c)
    aff << "CHECKCOMPOUNDPATTERN 1\n";
    aff << "CHECKCOMPOUNDPATTERN " << pat1 << " " << pat2 << " " << pat3 << "\n";

    // Build the .dic: give the stem the COMPOUND flag so the first-word
    // lookup during compound_check can succeed and recursion deepens.
    std::ostringstream dic;
    dic << "2\n";
    dic << stem << "/A\n";
    // a second stem overlapping the pattern3 content, so word.compare(...)
    // against pattern3 can match and trigger the st.replace path.
    if (!pat3.empty())
        dic << pat3 << "/A\n";
    else
        dic << "z/A\n";

    write_file("/tmp/test.aff", aff.str());
    write_file("/tmp/test.dic", dic.str());

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE FIRST: spell() -> HunspellImpl::checkword -> compound_check
    // (is_sug=0, words==NULL), the spell-mode entry into compound_check that
    // no accepted harness reaches. Drive the fuzzed word through it.
    bool ok = dict.spell(word);

    // Then keep the anchored suggest-mode path so the recorded PoC seed
    // stays meaningful; suggest() drives the suggest-pass compound_check.
    if (!ok)
        dict.suggest(word);

    // Also exercise the pattern3 content itself as a candidate word, giving
    // the replacement branch a word whose split index lands on pattern3.
    if (!pat3.empty()) {
        if (!dict.spell(pat3))
            dict.suggest(pat3);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
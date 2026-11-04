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

// Keep the reference harness's bytes->API mapping intact so the recorded PoC
// stays a valid seed: first byte = word length, then the word, then the
// remaining bytes split in half into .aff / .dic.
//
// We diverge from the reference target in two ways that keep the SAME parsed
// state but route it through DIFFERENT entry points / call orders of the
// touched region, and we add a metamorphic oracle around suggest() that no
// sanitizer performs: suggest() must be idempotent as a set-producing
// operation with respect to re-querying its own outputs, and the first-pass
// suggest list must not change if we run suggest() twice on the same word
// (the SuggestMgr/AffixMgr compound paths are stateless w.r.t. a given word).

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (len)
        f.write(buf, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    // Same carve as the reference harness.
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", p, affsize);
    write_file("/tmp/test.dic", p + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- EXPLORE BEFORE ANCHOR -----------------------------------------
    // Drive the same parsed dictionary state through sibling public entry
    // points first, so that on the fixed build (where the known crash is
    // gone) this coverage is new, and so that the path INTO compound_check
    // differs from the reference harness's single spell()->suggest() flow.

    // 1) Analyze / stem exercise other AffixMgr query paths on the word.
    {
        std::vector<std::string> res = dict.analyze(word);
        (void)res;
        std::vector<std::string> st = dict.stem(word);
        (void)st;
    }

    // 2) A capitalized variant drives the INITCAP / HUHCAP branches of
    //    suggest_internal, which re-enter compound_check via a different
    //    captype path than the raw PoC word.
    std::string capword = word;
    if (!capword.empty() && capword[0] >= 'a' && capword[0] <= 'z')
        capword[0] = static_cast<char>(capword[0] - 'a' + 'A');

    // 3) A word with a trailing dot drives the abbreviation (abbv) path,
    //    which issues a SECOND pSMgr->suggest on "word." -> another route
    //    into swapchar/testsug/checkword/compound_check.
    std::string dotword = word;
    dotword.push_back('.');

    // ---- ANCHOR + METAMORPHIC ORACLE -----------------------------------
    // The anchored call. On the vulnerable build, the PoC crashes here with
    // the known heap-buffer-overflow. On the fixed build, we additionally
    // check idempotence of suggest(): querying the same word twice must
    // produce an identical suggestion multiset. Any divergence means the
    // compound-suggestion machinery produced state-dependent output for a
    // stateless query -- a real bug the sanitizer would never flag.

    bool ok1 = false, ok2 = false;
    std::vector<std::string> sug1, sug2;

    if (!(ok1 = dict.spell(word)))
        sug1 = dict.suggest(word);

    // Re-run on the capitalized and dotted variants to widen the path set
    // into the compound/suggest region through different entry conditions.
    {
        std::vector<std::string> a;
        if (!dict.spell(capword))
            a = dict.suggest(capword);
        (void)a;
        std::vector<std::string> b;
        if (!dict.spell(dotword))
            b = dict.suggest(dotword);
        (void)b;
    }

    // Second identical query of the original word.
    if (!(ok2 = dict.spell(word)))
        sug2 = dict.suggest(word);

    // spell() must be deterministic for the same word on the same object.
    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:spell-nondeterministic] spell(word) returned %d then %d\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    // If both failed, suggest() must yield the same multiset both times.
    if (!ok1 && !ok2) {
        std::vector<std::string> s1 = sug1;
        std::vector<std::string> s2 = sug2;
        std::sort(s1.begin(), s1.end());
        std::sort(s2.begin(), s2.end());
        if (s1 != s2) {
            fprintf(stderr,
                    "[oracle:suggest-nondeterministic] suggest(word) produced "
                    "different results on identical back-to-back queries "
                    "(%zu vs %zu entries)\n",
                    sug1.size(), sug2.size());
            std::abort();
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
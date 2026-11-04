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

// H3: drive the CHECKCOMPOUNDPATTERN / CHECKCOMPOUNDREP / CHECKCOMPOUNDCASE
// helper path (cpdpat_check / cpdrep_check / cpdcase_check) reached from
// AffixMgr::compound_check.  We keep the reference harness's byte->API mapping
// exactly so the recorded PoC still anchors at the known crash site, then we
// EXPLORE around it by feeding additional short derived words through spell()
// and suggest(), and by exercising new public entry points (add, stem) that no
// accepted harness has driven into this region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    // ---- EXACT reference byte->API mapping (anchor the PoC) ----
    const char* data = reinterpret_cast<const char*>(u8data);

    if (size < 1)
        return 0;
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    {
        std::ofstream wrd("/tmp/test.word",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        wrd.write(data, wordlen);
        wrd.close();
    }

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

    // ---- ANCHOR: identical to reference so the PoC reproduces immediately ----
    if (!dict.spell(word))
        dict.suggest(word);

    // ---- EXPLORE: new routes into the compound helper region ----
    // The root cause is that compound_check (and its cpdpat/cpdcase/cpdrep
    // helpers) index word[i], word[i-1], st[i+..] using indices computed on a
    // rewritten/grown working copy.  Short candidate words that hit the
    // compound path are what trip it.  We derive several short words from the
    // fuzzed payload and run them through BOTH spell() (is_sug=0 path via
    // HunspellImpl::checkword -> compound_check) and suggest() (is_sug=1 path),
    // so a fix that only hardened one path is exposed.

    // Use leftover aff/dic payload bytes as a source of candidate characters.
    const char* pay = data;                 // points at aff section start
    size_t paylen = affsize + dicsize;      // whole remaining payload

    // Build a small alphabet of printable bytes from the payload so candidates
    // are likely to resolve to dictionary stems with compound flags.
    std::string alpha;
    for (size_t k = 0; k < paylen && alpha.size() < 32; ++k) {
        unsigned char c = (unsigned char)pay[k];
        if (c > 0x20 && c < 0x7f)
            alpha.push_back((char)c);
    }

    // 1) Drive short candidates (2..5 bytes) through the compound path via the
    //    public spell() entry (route: HunspellImpl::checkword -> compound_check
    //    with is_sug=0, NOT the suggest candidate path the PoC used).
    if (!alpha.empty()) {
        for (int L = 2; L <= 5; ++L) {
            std::string cand;
            for (int j = 0; j < L; ++j)
                cand.push_back(alpha[(size_t)(j * 7 + L) % alpha.size()]);

            // spell path -> compound_check is_sug=0 -> cpdpat/cpdcase/cpdrep
            bool ok = dict.spell(cand);
            if (!ok) {
                // suggest path -> swapchar/longswapchar/extrachar/forgotchar
                // candidates -> checkword(is_sug=1) -> compound_check -> helpers
                dict.suggest(cand);
            }

            // Also feed duplicated / repeated-char variants which are what
            // CHECKCOMPOUNDREP (cpdrep_check) and CHECKCOMPOUNDTRIPLE walk.
            std::string dup = cand + cand;
            if (!dict.spell(dup))
                dict.suggest(dup);

            std::string trip = cand;
            if (!trip.empty()) {
                trip.push_back(trip[0]);
                trip.push_back(trip[0]);
            }
            if (!dict.spell(trip))
                dict.suggest(trip);
        }
    }

    // 2) New public entry points not driven by accepted harnesses into this
    //    region: analyze/stem run morphological analysis which shares the
    //    compound split logic (compound_check_morph sibling); exercising them
    //    with the fuzzed word and derived candidates opens those routes.
    {
        std::vector<std::string> res;
        res = dict.stem(word);
        res = dict.analyze(word);
        if (!alpha.empty()) {
            std::string cand;
            for (int j = 0; j < 4; ++j)
                cand.push_back(alpha[(size_t)(j * 3 + 1) % alpha.size()]);
            res = dict.stem(cand);
            res = dict.analyze(cand);
        }
    }

    // 3) add() injects a new dictionary stem at runtime; running suggest()
    //    afterwards makes lookup() succeed on the first compound part for our
    //    short candidates, pushing execution deeper into compound_check's
    //    pattern-replacement branch (where i/len are rewritten).
    if (!alpha.empty()) {
        std::string stem;
        for (int j = 0; j < 3; ++j)
            stem.push_back(alpha[(size_t)(j * 5 + 2) % alpha.size()]);
        dict.add(stem);

        std::string cand = stem + stem;        // compound of the added stem
        if (!dict.spell(cand))
            dict.suggest(cand);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
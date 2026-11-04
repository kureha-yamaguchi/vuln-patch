/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

// H4 route: drive the recorded PoC through Hunspell::spell() FIRST
// (HunspellImpl::checkword -> AffixMgr::compound_check, is_sug=0) before
// the suggest() path that the reference harness and all accepted harnesses use.
// spell() reaches compound_check along a path with words==NULL and no
// suggestion mutation; a REP/MAP-shaped .aff still exercises cpdrep_check /
// cpdpat_check inside compound_check with substring/replaced candidates.
//
// Byte-to-API mapping is kept IDENTICAL to the reference harness so the
// recorded PoC remains a valid seed: data[0] = word length, then the word,
// then the remainder split into .aff and .dic halves.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data0, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data0);

    // use first byte as len of following word to feed into the spell checking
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

    // take the rest and split into two, to make aff and dic
    size_t affsize = size / 2;

    std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE (H4): exercise the spell() entry point FIRST.
    //
    // spell() -> HunspellImpl::checkword -> AffixMgr::compound_check with
    // is_sug=0 and words==NULL.  This is a distinct entry into the same
    // region than the accepted-set suggest() path (which goes through
    // SuggestMgr::suggest/swapchar/testsug/checkword with is_sug=1).
    // The same cmin/cmax/word[i±1] over-read assumption holds here, but a
    // fix applied only in the SuggestMgr candidate machinery would not
    // cover this path.
    //
    // We drive the candidate through spell() unconditionally (not gated on
    // the suggest() result), so that on the FIXED build the whole harness
    // runs and the fuzzer can explore the spell/checkword route from here.
    bool spelled = dict.spell(word);

    // Also exercise spell() over close variants whose lengths differ from
    // the input word (the REP/MAP table in the .aff rewrites candidates to
    // substrings of differing length inside compound_check's cpdrep_check /
    // cpdpat_check): feed trailing-truncated and extended forms so the
    // cmax-vs-size assumption is probed with word lengths the input word
    // itself does not carry.
    if (!word.empty()) {
        std::string shorter = word.substr(0, word.size() - 1);
        dict.spell(shorter);
    }
    {
        std::string longer = word;
        longer.push_back(longer.empty() ? 'a' : longer[0]);
        dict.spell(longer);
    }

    // Finally, keep the suggest() anchor so the recorded PoC still reaches
    // the known crash site (mirrors the reference harness's bytes-to-API
    // mapping exactly). On the vulnerable build the spell() path above runs
    // first and may crash there; otherwise suggest() reproduces the anchor.
    if (!spelled)
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
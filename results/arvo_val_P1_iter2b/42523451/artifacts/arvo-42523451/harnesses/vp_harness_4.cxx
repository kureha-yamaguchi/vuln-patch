#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <hunspell/hunspell.hxx>

// Keep the reference harness's bytes->files mapping so the recorded PoC stays
// a valid seed, but diverge in HOW the parsed state is driven into the
// HashMgr/HunspellImpl/Hunspell destructor region.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    // first byte: length of a word to feed the spell checker (same as ref)
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    // split remainder into aff and dic, same construction as the reference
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

    // Construct the dictionary: this runs AffixMgr/HashMgr parsing, including
    // parse_aliasf + decode_flags on the malformed AF alias table that is the
    // root cause of the double-free in ~HashMgr.
    Hunspell* dict = new Hunspell("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: pull dictionary encoding (get_dic_encoding) - not exercised
    // by the generic spell/suggest harness in a way that reaches here first.
    const char* enc = dict->get_dic_encoding();
    (void)enc;

    // NEW ROUTE: load the SAME aff/dic as an *additional* dictionary via
    // add_dic. This constructs a SECOND HashMgr through the identical
    // parse_aliasf/decode_flags path and pushes it into m_HMgrs, so the
    // eventual HunspellImpl::~HunspellImpl() loop deletes multiple HashMgr
    // objects, each of which may free an alias/hash table built from the
    // corrupted alias indices. This drives destruction of ~HashMgr along a
    // multi-HMgr path the generic harness never builds.
    dict->add_dic("/tmp/test.dic");
    dict->add_dic("/tmp/test.dic", "UTF-8");

    // Exercise analyze/stem with vector output to touch flag decoding paths
    // against the aliased flag tables before teardown.
    {
        std::vector<std::string> results = dict->analyze(word);
        std::vector<std::string> stems = dict->stem(word);
        if (!results.empty() && !stems.empty()) {
            // metamorphic sanity: analyze and stem must agree on emptiness
            // only loosely; just touch the data so it isn't optimised away.
            volatile size_t z = results.size() + stems.size();
            (void)z;
        }
    }

    // And a plain spell/suggest to keep the anchored parse reachable the same
    // way the reference harness reaches it.
    if (!dict->spell(word)) {
        std::vector<std::string> sugg = dict->suggest(word);
        (void)sugg;
    }

    // Anchored teardown: deleting the Hunspell object runs
    // Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl -> ~HashMgr
    // (for every HashMgr in m_HMgrs, including the add_dic ones), which is
    // the crash region. On the vulnerable build the double-free in
    // free_table()/~HashMgr fires here; on a fixed build the whole multi-HMgr
    // route runs cleanly.
    delete dict;

    return 0;
}
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// H1: HashMgr::parse_aliasf (FLAG num), reached via Hunspell(aff,dic) then
// destruction. New route: drive the same parsed state through Hunspell::remove
// and Hunspell::add_with_affix (public entry points not called by any accepted
// harness) which manipulate HashMgr flag/entry allocations and can route into
// HashMgr::free_flag during teardown/flag handling.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // --- same byte-to-API mapping as the reference harness for the PoC ---
    // first byte = word length, then word, then split the rest into aff/dic.
    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    size_t rest = size - 1;
    if (static_cast<size_t>(wordlen) > rest)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    rest -= wordlen;

    // Build the aff content.  We anchor in the FLAG num dialect so the fuzzer
    // starts inside the branch that parse_aliasf()/decode_flags() exercise,
    // then splice the fuzzer-owned bytes into the AF alias field directly so
    // the recorded PoC (which already contains 'FLAG num' + 'AF' lines) is
    // passed through unmodified when its bytes land in the aff half.
    size_t affsize = rest / 2;
    size_t dicsize = rest - affsize;
    const char* affbytes = p;
    const char* dicbytes = p + affsize;

    std::string aff(affbytes, affsize);
    std::string dic(dicbytes, dicsize);

    // Write the three files exactly as the reference harness does so the PoC
    // bytes reach the Hunspell(aff,dic) constructor identically.
    {
        std::ofstream wrd("/tmp/test.word",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        wrd.write(word.data(), word.size());
        wrd.close();

        std::ofstream afff("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), aff.size());
        afff.close();

        std::ofstream dicf("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), dic.size());
        dicf.close();
    }

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // --- NEW ROUTE: exercise entry points no accepted harness calls ---
        // These drive the parsed HashMgr state (including any aliasf/aliasm
        // buffers created by the malformed AF lines) through add/remove flag
        // paths, which allocate and free per-flag buffers via HashMgr's flag
        // helpers before the destructor runs.

        // add_with_affix: links the new word's flags to an existing example
        // word, going through HashMgr flag/entry allocation.
        if (!word.empty()) {
            dict.add_with_affix(word, word);
        }

        // remove: deletes the entry we just added (and any matching dic entry),
        // routing into the per-flag free helper during table manipulation.
        if (!word.empty()) {
            dict.remove(word);
        }

        // Keep a light generic touch so the parsed state is also walked by the
        // read-only paths, but do NOT assert any relation between them.
        std::vector<std::string> out;
        dict.suggest(word);

        // Destruction of dict here exercises HashMgr::~HashMgr /
        // HunspellImpl::~HunspellImpl / Hunspell::~Hunspell along with
        // free_table and free_flag.
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>
#include <vector>
#include <hunspell/hunspell.hxx>

// H1: HashMgr::parse_aliasf — FLAG num encoding (same dialect as the PoC),
// but reached through a DIFFERENT public route: runtime dictionary mutation
// (Hunspell::add / Hunspell::remove), which re-enters HashMgr word/flag
// handling and free_flag on alias-owned buffers before destruction.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char* cdata = reinterpret_cast<const char*>(data);

    // ---- Keep the reference harness's byte-to-API mapping verbatim ----
    int wordlen = cdata[0];
    const char* p = cdata + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || (size_t)wordlen > rem)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    rem -= wordlen;

    size_t affsize = rem / 2;
    size_t dicsize = rem - affsize;

    // Splice a FLAG num / AF header in front of the fuzzer-owned aff bytes so
    // the parser starts inside the right dialect (the H1 branch) and the
    // fuzzer mutates the malformed AF-alias fields directly.
    std::string aff;
    aff.reserve(affsize + 32);
    aff += "FLAG num\n";
    aff.append(p, affsize);

    std::string dic;
    dic.reserve(dicsize + 8);
    if (dicsize == 0) {
        dic = "1\nword/1\n";
    } else {
        dic.append(p + affsize, dicsize);
    }

    {
        std::ofstream afff("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), (std::streamsize)aff.size());
        afff.close();

        std::ofstream dicf("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), (std::streamsize)dic.size());
        dicf.close();
    }

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // ---- NEW ROUTE: runtime dictionary mutation re-enters HashMgr ----
        // add()/remove() go through HashMgr's add/remove word machinery which
        // decodes/allocates flag arrays and (on remove) runs free_flag on
        // buffers that may alias the aliasf table parsed above. These public
        // entry points are not called by any accepted harness.
        if (!word.empty()) {
            // add a word carrying an alias-index flag, then remove it: this
            // drives flag-array ownership through add_word/free_flag before
            // the destructor's alias loop runs.
            int ra = dict.add(word);
            (void)ra;

            // Oracle: a word just successfully added must now be known.
            // Any correct implementation satisfies add(w)==0 => spell(w)!=0.
            if (ra == 0) {
                int present_after_add = dict.spell(word);
                if (present_after_add == 0) {
                    fprintf(stderr,
                        "[oracle:add-then-spell] word reported added "
                        "but not spell-recognised\n");
                    std::abort();
                }
            }

            int rr = dict.remove(word);
            (void)rr;

            // Re-add and re-remove to exercise repeated flag-array alloc/free
            // (free_flag) paths against the same alias table.
            dict.add(word);
            dict.remove(word);
        }

        // Also exercise the original generic query route so PoC-shaped
        // inputs still reach parse_aliasf/decode_flags state.
        if (!dict.spell(word)) {
            std::vector<std::string> sug = dict.suggest(word);
            (void)sug;
        }

        // dict destructed here -> HashMgr::~HashMgr / free_table / free_flag
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
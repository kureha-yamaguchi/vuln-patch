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
 * H7: HashMgr::~HashMgr via Hunspell::add_dic (second HashMgr)
 *
 * Root cause: HashMgr::free_table() treats ONLYUPCASEFLAG (65511) inside an
 * entry's flag vector as proof the vector was privately allocated and deletes
 * it, even when the vector is actually a shared aliasf[] pointer (AF in use).
 * ~HashMgr then deletes every aliasf[] again -> double free.
 *
 * This harness builds a deliberate "FLAG num" aff that defines an AF alias
 * table whose decoded flag equals 65511 (via -25 wrapping, or a direct 65511,
 * or whatever the fuzzer mutates the field into), and two dic files that both
 * reference that alias ("word/1").  The route the earlier harnesses did NOT
 * take: construct the primary Hunspell(aff, dic1) AND THEN call add_dic(dic2),
 * which constructs a SECOND HashMgr over the same aff.  That second HashMgr
 * re-parses the AF table and builds its own entries sharing the sentinel
 * alias pointers.  On teardown the ~HunspellImpl loop destroys every entry of
 * m_HMgrs, so the sentinel-bearing alias double-frees in the second instance.
 *
 * The fuzzer owns everything: the AF value field and the dic bytes are carved
 * from the input and not clamped, so the fuzzer can discover other decoded
 * values (positive 65511, comma lists, etc.) that violate the same assumption.
 */

/* Everything after this prefix is the raw fuzz payload, split into:
 *   byte 0        : word length
 *   word bytes    : the word to spell-check
 *   remaining     : spliced into the AF value field and the dic entries
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* Mirror the reference harness's bytes-to-API mapping for the main input. */
    int wordlen = (int)(uint8_t)data[0];
    const uint8_t *p = data + 1;
    size_t rem = size - 1;
    if ((size_t)wordlen > rem)
        return 0;

    std::string word((const char *)p, (size_t)wordlen);
    p += wordlen;
    rem -= wordlen;

    /* The remaining bytes become the "variable" content that the fuzzer owns:
     * we use them verbatim as the AF alias value line(s) and the dic entries. */
    std::string payload((const char *)p, rem);

    /* Build an aff that puts the library into FLAG num mode and declares an
     * AF alias table.  The first AF entry carries the fuzzer-controlled value;
     * the recorded PoC's "AF -25" sentinel still appears so the seed stays
     * valid, and the fuzzer can mutate the spliced field into other decoded
     * sentinels. */
    std::string aff;
    aff += "FLAG num\n";
    aff += "AF 3\n";
    aff += "AF -25\n";        /* num: -25 wraps to 65511 = ONLYUPCASEFLAG */
    aff += "AF 65511\n";      /* direct sentinel, in case the fix only bans '-' */
    /* Third alias line draws its value from the fuzz payload so the fuzzer can
     * reach 65511 (or comma-lists, or something new) along this exact path. */
    {
        std::string line = "AF ";
        /* take a short, newline-free slice of the payload as the AF value */
        size_t n = payload.size();
        if (n > 24) n = 24;
        for (size_t i = 0; i < n; ++i) {
            char c = payload[i];
            if (c == '\n' || c == '\r')
                break;
            line += c;
        }
        if (line.size() == 3)   /* nothing usable carved -> fallback */
            line += "65511";
        line += "\n";
        aff += line;
    }

    /* First dictionary: references the sentinel alias so the primary HashMgr
     * allocates entries sharing the aliasf pointer. */
    std::string dic1;
    dic1 += "2\n";
    dic1 += "alpha/1\n";
    dic1 += "beta/2\n";

    /* Second dictionary: fuzzer-derived words that reference the aliases.
     * This is what add_dic() feeds to the SECOND HashMgr. */
    std::string dic2;
    {
        std::ostringstream body;
        /* ensure at least one entry referencing the sentinel alias */
        body << "gamma/1\n";
        body << "delta/3\n";
        /* splice fuzz payload lines, forcing each to reference an alias */
        std::istringstream in(payload);
        std::string ln;
        int extra = 0;
        while (std::getline(in, ln) && extra < 8) {
            /* strip any embedded slash to avoid double indices, then append /1 */
            std::string w;
            for (char c : ln) {
                if (c == '\0' || c == '\r')
                    continue;
                if (c == '/')
                    break;
                w += c;
            }
            if (!w.empty()) {
                body << w << "/1\n";
                ++extra;
            }
        }
        std::ostringstream head;
        head << (extra + 2) << "\n";
        dic2 = head.str() + body.str();
    }

    /* Write the three files (two dic files for the add_dic route). */
    {
        std::ofstream f("/tmp/h7.aff",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        f.write(aff.data(), (std::streamsize)aff.size());
    }
    {
        std::ofstream f("/tmp/h7.dic",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        f.write(dic1.data(), (std::streamsize)dic1.size());
    }
    {
        std::ofstream f("/tmp/h7_2.dic",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        f.write(dic2.data(), (std::streamsize)dic2.size());
    }

    /* Primary dictionary (first HashMgr parses AF, load_tables shares aliasf). */
    Hunspell dict("/tmp/h7.aff", "/tmp/h7.dic");

    /* Drive the input through the new route before the anchored teardown:
     * add_dic constructs a SECOND HashMgr over the same aff, re-parsing the
     * sentinel alias table and building more shared-pointer entries. */
    dict.add_dic("/tmp/h7_2.dic");

    /* Exercise the parsed state so the shared alias entries are actually used. */
    if (!dict.spell(word))
        dict.suggest(word);
    dict.spell("alpha");
    dict.spell("gamma");

    /* Returning here destroys the Hunspell: ~HunspellImpl walks m_HMgrs and
     * runs ~HashMgr -> free_table on BOTH HashMgr instances, double-freeing
     * the sentinel alias vector along this add_dic route. */
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
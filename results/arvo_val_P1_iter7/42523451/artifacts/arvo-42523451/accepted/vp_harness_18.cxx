/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// H3: HashMgr::decode_flags(FLAG num, positive 65511 or comma-list values)
//
// Route: build an .aff forced into "FLAG num" mode, with an AF (alias flags)
// table. The fuzzer owns the raw text of the AF entry values, so it can
// discover "65511" directly, or sentinel-in-a-comma-list ("1,65511",
// "7,65511,3"), or the original "-25" wrap. A dic word referencing that alias
// via "/N" shares the alias pointer; free_table() frees it because it contains
// ONLYUPCASEFLAG (65511), then ~HashMgr frees aliasf[] again => double free.
//
// This differs from the PoC route by:
//  - fixing the aff container header (FLAG num + AF count) in the harness so
//    the fuzzer starts inside the right dialect instead of discovering it;
//  - letting the fuzzer own the numeric AF value text (positive / comma-list /
//    negative) directly rather than only mutating the PoC body;
//  - exercising additional public entry points (analyze, stem, add_dic) that
//    build/share flag vectors before the destructor runs, so on the fixed
//    build the new route is really walked.

static std::string carve_line(const uint8_t*& p, size_t& n) {
    // read bytes up to a 0x0a or end, strip embedded newlines
    std::string s;
    while (n > 0) {
        uint8_t c = *p++;
        --n;
        if (c == '\n')
            break;
        s.push_back((char)c);
    }
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    const uint8_t* p = data;
    size_t n = size;

    // first byte = word length (same mapping as reference harness)
    int wordlen = (int)(*p++);
    --n;
    if (wordlen < 0 || (size_t)wordlen > n)
        return 0;

    std::string word((const char*)p, (size_t)wordlen);
    p += wordlen;
    n -= wordlen;

    // The remaining bytes are split into "field lines" owned by the fuzzer.
    // Field 1: the AF value text for alias index 1 (this is the controlling
    //          field for H3 - give the fuzzer the whole range).
    // Field 2: the AF value text for alias index 2.
    // Field 3: the dic flag reference text for the word (e.g. "1", "2", "1,2").
    // Field 4..: free-form extra aff lines.
    std::string af1 = carve_line(p, n);
    std::string af2 = carve_line(p, n);
    std::string dicref = carve_line(p, n);
    std::string extra((const char*)p, n);

    if (af1.empty())
        af1 = "65511";          // default seed value = ONLYUPCASEFLAG
    if (af2.empty())
        af2 = "1,65511";        // sentinel inside a comma list
    if (dicref.empty())
        dicref = "1";

    // Build the .aff in-memory then write it (library consumes file paths only).
    std::ostringstream aff;
    aff << "FLAG num\n";
    aff << "AF 2\n";
    aff << "AF " << af1 << "\n";
    aff << "AF " << af2 << "\n";
    if (!extra.empty())
        aff << extra << "\n";

    std::ostringstream dic;
    // one word, referencing an alias index via "/N"
    dic << "2\n";
    std::string w = word.empty() ? std::string("test") : word;
    dic << w << "/" << dicref << "\n";
    dic << "Second/" << dicref << "\n";

    {
        std::ofstream af("/tmp/h3_test.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = aff.str();
        af.write(s.data(), (std::streamsize)s.size());
    }
    {
        std::ofstream df("/tmp/h3_test.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = dic.str();
        df.write(s.data(), (std::streamsize)s.size());
    }

    // Construct the dictionary: this parses FLAG num + AF table through
    // decode_flags/parse_aliasf/load_tables - the frames in the alloc stack.
    Hunspell dict("/tmp/h3_test.aff", "/tmp/h3_test.dic");

    std::string query = word.empty() ? std::string("test") : word;

    // Drive the shared-alias flag vectors through several public entry points
    // BEFORE teardown, so on the fixed build the route is really walked and
    // mutation explores from here. These calls read the flag vectors that
    // carry the sentinel.
    if (!dict.spell(query)) {
        dict.suggest(query);
    }

    // analyze/stem traverse the morphological/affix machinery over the same
    // alias-shared flag vectors - a route the reference harness never takes.
    {
        std::vector<std::string> res = dict.analyze(query);
        (void)res;
    }
    {
        std::vector<std::string> res = dict.stem(query);
        (void)res;
    }

    // add_dic builds a SECOND HashMgr from the same aff/dic, parsing AF again
    // and creating another sentinel-bearing alias table. Both HashMgrs are
    // destroyed in ~HunspellImpl's m_HMgrs loop.
    dict.add_dic("/tmp/h3_test.dic");

    // Run queries again against the enlarged dictionary set.
    if (!dict.spell(query)) {
        dict.suggest(query);
    }

    // Destructor runs here -> ~Hunspell -> ~HunspellImpl -> ~HashMgr ->
    // free_table() frees shared alias vector, then aliasf[] frees it again.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
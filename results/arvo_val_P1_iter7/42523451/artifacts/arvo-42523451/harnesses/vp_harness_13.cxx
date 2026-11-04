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

/*
 * H1: HashMgr::decode_flags FLAG long branch.
 *
 * The long-flag branch builds each flag as (c1<<8)|c2. The two bytes
 * "\xff\xe7" yield 65511 == ONLYUPCASEFLAG with no sign trick at all.
 * We put those two bytes into an AF alias line, then reference that alias
 * from a dic word (word/1). On teardown free_table() deletes the alias
 * vector because TESTAFF(astr, ONLYUPCASEFLAG) holds, and ~HashMgr()
 * then deletes aliasf[] again -> double free.
 *
 * ROUTE: we build the .aff with "FLAG long" and splice the TWO fuzz-owned
 * flag bytes into the AF line, so the fuzzer starts inside the long dialect.
 * Before the anchored destructor path we exercise different public entry
 * points than the reference harness (analyze / stem / generate / add /
 * add_dic) to drive new routes through the shared-alias state.
 */

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // layout: [wordlen][word bytes][flagbyte0][flagbyte1][extra bytes...]
    if (size < 4)
        return 0;

    size_t pos = 0;
    int wordlen = data[pos++];
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size - pos)
        return 0;

    std::string word(reinterpret_cast<const char*>(data + pos),
                     static_cast<size_t>(wordlen));
    pos += static_cast<size_t>(wordlen);

    if (size - pos < 2)
        return 0;

    // The two flag bytes are fully fuzzer-owned: in FLAG long mode they
    // become (c1<<8)|c2. The whole 0..65535 range is given to the fuzzer;
    // 0xff 0xe7 == 65511 == ONLYUPCASEFLAG is the sentinel of interest.
    unsigned char fb0 = data[pos++];
    unsigned char fb1 = data[pos++];

    // Remaining bytes flow into an extra dictionary word list, so mutations
    // can push more alias-referencing entries through load_tables/add_word.
    std::string extra(reinterpret_cast<const char*>(data + pos), size - pos);

    // Build the .aff with FLAG long and an AF alias table. The alias flag is
    // the raw 2 fuzz bytes -> long branch decodes them without any atoi path.
    std::string aff;
    aff += "FLAG long\n";
    aff += "AF 1\n";
    aff += "AF ";
    aff.push_back(static_cast<char>(fb0));
    aff.push_back(static_cast<char>(fb1));
    aff += "\n";

    // Build the .dic: a word referencing alias index 1, plus any extra bytes
    // the fuzzer provides as further lines (each may reference /1 too).
    std::string dic;
    dic += "2\n";
    dic += "aaa/1\n";
    dic += "bbb/1\n";
    if (!extra.empty()) {
        dic += extra;
        dic += "\n";
    }

    write_file("/tmp/h1_test.aff", aff);
    write_file("/tmp/h1_test.dic", dic);

    {
        Hunspell dict("/tmp/h1_test.aff", "/tmp/h1_test.dic");

        // Drive the same aliased/sentinel-bearing state through public entry
        // points the reference harness does not use, before teardown.
        std::vector<std::string> out;

        dict.analyze("aaa");
        dict.stem("aaa");
        dict.analyze(word);
        dict.stem(word);
        dict.generate("aaa", "bbb");

        // Runtime insertion that may create entries sharing alias pointers.
        dict.add("ccc");
        dict.add_with_affix("ddd", "aaa");

        // A second HashMgr via add_dic parses the same AF again (H7-adjacent
        // route, but exercised here before the H1 destructor fires), giving
        // another shared-sentinel alias vector to destroy.
        dict.add_dic("/tmp/h1_test.dic");

        if (!dict.spell(word))
            dict.suggest(word);

        dict.remove("aaa");

        // ~Hunspell -> ~HunspellImpl -> ~HashMgr -> free_table + aliasf loop
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
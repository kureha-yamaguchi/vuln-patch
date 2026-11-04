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

// H8: HashMgr::load_tables (dic flags without AF).
// route: Hunspell ctor with 'FLAG num' and dic 'word/<fuzz>' -> spell/suggest/stem/analyze -> ~Hunspell
// We scaffold the .aff as 'FLAG num' (no AF table) and splice the fuzz bytes into
// the dic word's flag field, so load_tables()->decode_flags() parses user-controlled
// numeric flags that can equal ONLYUPCASEFLAG (65511) via -25 wrap or direct value.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;

    // Keep the reference harness byte-to-API mapping for the anchor word:
    // first byte = word length, then word bytes.
    int wordlen = (int)(signed char)data[0];
    const uint8_t* p = data + 1;
    size_t remaining = size - 1;

    if (wordlen < 0)
        wordlen = 0;
    if ((size_t)wordlen > remaining)
        return 0;

    std::string word((const char*)p, (size_t)wordlen);
    p += wordlen;
    remaining -= (size_t)wordlen;

    // The rest of the bytes are the fuzz-owned flag text spliced into the dic.
    std::string flagtext((const char*)p, remaining);

    // Strip embedded newlines from the flag text so it stays on one dic line;
    // keep everything else (digits, minus signs, commas) under fuzzer control.
    for (size_t i = 0; i < flagtext.size(); ++i) {
        if (flagtext[i] == '\n' || flagtext[i] == '\r')
            flagtext[i] = ' ';
    }

    // Build the .aff: FLAG num, NO AF table. This forces load_tables()/decode_flags()
    // down the numeric branch with aliasf empty -- the H8 variant.
    std::string aff = "FLAG num\n";

    // Build the .dic: one entry whose flag field is fuzz-controlled.
    // "word/<fuzz>" -> decode_flags parses <fuzz> as a comma list of numeric flags.
    std::string dicword = word.empty() ? std::string("aaaa") : word;
    std::string dic;
    dic += "1\n";
    dic += dicword;
    dic += "/";
    dic += flagtext;
    dic += "\n";

    std::ofstream afff("/tmp/h8_test.aff",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    afff.write(aff.data(), (std::streamsize)aff.size());
    afff.close();

    std::ofstream dicf("/tmp/h8_test.dic",
                       std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dicf.write(dic.data(), (std::streamsize)dic.size());
    dicf.close();

    {
        // Construct inside a scope so the destructor (the anchored ~Hunspell ->
        // ~HunspellImpl -> ~HashMgr -> free_table) runs within this input.
        Hunspell dict("/tmp/h8_test.aff", "/tmp/h8_test.dic");

        // Drive the parsed state through multiple public entry points BEFORE the
        // anchored teardown, so on the fixed build the fuzzer explores from here.
        std::string probe = word.empty() ? dicword : word;

        if (!dict.spell(probe)) {
            dict.suggest(probe);
        }

        // Sibling entry points not needed for the crash but open the route further:
        // stem() and analyze() both consult the hash entries whose flag vectors
        // are the ones load_tables decoded.
        dict.stem(probe);
        dict.analyze(probe);

        // Also exercise the capitalized form, which pushes add_hidden_capitalized_word
        // paths and ONLYUPCASEFLAG handling over the same shared flag vectors.
        if (!probe.empty()) {
            std::string cap = probe;
            if (cap[0] >= 'a' && cap[0] <= 'z')
                cap[0] = (char)(cap[0] - 'a' + 'A');
            dict.spell(cap);
            dict.suggest(cap);
        }

        // dict goes out of scope here -> destructor chain into ~HashMgr/free_table.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
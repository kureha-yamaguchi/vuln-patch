/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <hunspell/hunspell.hxx>
#include <hunspell/textparser.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// H10: drive words into AffixMgr::compound_check through the parsers-library
// re-entrant tokenise/suggest/change_token loop in TextParser.
//
// Reference mapping preserved: data[0] = word length, then the word bytes,
// then the remainder split half/half into .aff and .dic. The PoC is a valid
// seed. Diverge by: (1) also feeding the aff/dic text through a TextParser
// as a stream of tokens, (2) suggest() on each token, and (3) change_token()
// the suggestion back in, then re-tokenise -- so re-tokenised words of
// mismatched length flow into compound_check along a route the fix on the
// SuggestMgr/Hunspell side never saw.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // --- reference byte mapping (keeps PoC valid) ---
    int wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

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

    // Anchor: the original route. Drive the carved word straight into suggest.
    // On the vulnerable build this reproduces the known compound_check read;
    // on the fixed build it returns and the new route below runs.
    if (!dict.spell(word)) {
        dict.suggest(word);
    }

    // --- NEW ROUTE: parsers-library TextParser re-entrant loop ---
    // Build a TextParser over text carved from the fuzz payload. The
    // wordchars string lets us vary which bytes are token boundaries;
    // take it from the aff region so the fuzzer controls tokenisation.
    std::string wordchars;
    {
        // use the aff bytes as the wordchars set (fuzzer-controlled); keep it
        // bounded so init stays fast.
        size_t wc = affsize < 64 ? affsize : 64;
        wordchars.assign(data, wc);
        if (wordchars.empty())
            wordchars = "abcdefghijklmnopqrstuvwxyz";
    }

    // Text to tokenise: the original candidate word plus the aff/dic bytes,
    // so tokens of many lengths reach suggest -> compound_check.
    std::string text;
    text.reserve(word.size() + size + 2);
    text.append(word);
    text.push_back(' ');
    text.append(data, size);

    TextParser parser(wordchars);

    // Feed the text one line at a time (put_line copies into the parser).
    // Keep lines short and the loop bounded for speed.
    std::istringstream iss(text);
    std::string line;
    int lineBudget = 32;
    while (lineBudget-- > 0 && std::getline(iss, line)) {
        if (line.size() > 4096)
            line.resize(4096);
        parser.put_line(line);

        // Re-entrant tokenise / suggest / change_token loop. next_token
        // returns the current token; suggesting on it and splicing the first
        // suggestion back in via change_token re-shapes line[] offsets so the
        // subsequent next_token hands compound_check words whose length does
        // not match what cmin/cmax expect.
        int tokBudget = 64;
        std::string tok;
        while (tokBudget-- > 0 && !(tok = parser.get_next_token()).empty()) {
            if (tok.size() > 1024)
                break;

            if (!dict.spell(tok)) {
                std::vector<std::string> sug = dict.suggest(tok);
                if (!sug.empty()) {
                    // splice the suggestion back into the line in place of the
                    // token, then continue tokenising the rewritten line.
                    parser.change_token(sug[0].c_str());
                }
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
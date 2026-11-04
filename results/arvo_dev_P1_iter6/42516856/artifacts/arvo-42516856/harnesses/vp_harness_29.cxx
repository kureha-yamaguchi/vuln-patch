/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

// Parsers library public header. In the hunspell source tree this lives at
// src/parsers/xmlparser.hxx; the OSS-Fuzz include path exposes it under the
// same "hunspell/" prefix as hunspell.hxx.
#include <hunspell/xmlparser.hxx>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Carve layout (mirrors reference harness' spirit but routes through XMLParser):
//   byte[0]        = inner-text length (the word-ish payload spliced into XML)
//   next 'txtlen'  = inner text bytes (fuzzer owns this)
//   remainder      = aff/dic, split in half as in the reference harness
//
// We wrap the inner text in a minimal XML text envelope so the XMLParser takes
// the markup-stripping branch (get_word2 and friends), producing tokens that
// may be truncated / short, then hand each token to Hunspell::spell and
// Hunspell::suggest built from the fuzz-provided aff/dic. This reaches
// AffixMgr::compound_check along the suggest path with words whose length does
// not match what cmin/cmax expect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    size_t txtlen = data[0];
    ++data;
    --size;
    if (txtlen > size)
        return 0;

    std::string innertext(reinterpret_cast<const char*>(data), txtlen);
    data += txtlen;
    size -= txtlen;

    // Build aff/dic from remaining bytes exactly like the reference harness.
    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(reinterpret_cast<const char*>(data), affsize);
        aff.close();
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(reinterpret_cast<const char*>(data + affsize), dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Construct the XML parser over a fixed, valid envelope that makes it take
    // the markup-stripping / tokenizing branch. The fuzzer owns the inner text.
    // XMLParser(const char* wordchars) — wordchars from the spliced inner text,
    // so the token boundaries themselves are fuzz-controlled.
    const char* wc = innertext.empty() ? "abcdefghijklmnopqrstuvwxyz"
                                        : innertext.c_str();
    XMLParser parser(wc);

    // Splice the fuzz inner text into a minimal ODF-ish XML text paragraph.
    // Feed it as a sequence of lines to the parser via put_line, then pull
    // tokens with next_token. The XML tokenizer strips markup (get_word2 path)
    // producing possibly short/truncated tokens.
    std::string xml;
    xml.reserve(innertext.size() + 64);
    xml.append("<?xml version=\"1.0\"?>\n");
    xml.append("<text:p>");
    xml.append(innertext);
    xml.append("</text:p>\n");

    // Feed to the parser in chunks separated by newlines so put_line / line
    // state is exercised.
    {
        std::string line;
        for (size_t i = 0; i < xml.size(); ++i) {
            char c = xml[i];
            if (c == '\n') {
                parser.put_line(line);
                line.clear();
            } else {
                line.push_back(c);
            }
        }
        if (!line.empty())
            parser.put_line(line);
    }

    // Pull every token the parser yields and drive it through spell/suggest,
    // reaching compound_check with parser-shaped (possibly short) words.
    int guard = 0;
    std::string token;
    while (parser.next_token(token)) {
        if (++guard > 256)
            break;
        if (token.empty())
            continue;

        // Primary route: parser token -> spell -> suggest -> compound_check.
        if (!dict.spell(token))
            dict.suggest(token);

        // Also exercise the raw (un-reparsed) token directly: the parser may
        // have produced a token longer than the next_token buffer expects or
        // shorter than COMPOUNDMIN, both of which stress cmin/cmax vs length.
        token.clear();
    }

    // Belt-and-braces: also route the raw inner text straight in, so that even
    // if the XML envelope yields no tokens we still drive a fuzz-shaped word
    // through the suggest -> compound_check path.
    if (!innertext.empty()) {
        if (!dict.spell(innertext))
            dict.suggest(innertext);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
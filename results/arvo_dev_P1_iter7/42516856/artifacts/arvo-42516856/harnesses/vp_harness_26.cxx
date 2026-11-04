#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>
// TextParser lives in the parsers library; its header declares the public API
// (put_line / next_token / get_token / change_token / set_url_checking).
#include <hunspell/../parsers/textparser.hxx>

// Anchor the known crash path via Hunspell::suggest(word), exactly as the
// reference harness maps bytes->API (first byte = word length, rest split
// evenly into .aff and .dic). Then diverge: drive the SAME produced
// suggestions through TextParser::change_token, a parallel stale-index
// rewrite site that no accepted harness exercises.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // ---- same carving as the reference harness ----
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

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTE: text tokenizer rewrite site ----
    // Build a wordchars table from the word bytes themselves so the tokenizer
    // segments the fuzz line the way the dictionary expects. Keep it non-empty
    // so TextParser can be constructed; use a default alphabet otherwise.
    std::string wordchars =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    for (size_t i = 0; i < word.size(); ++i) {
        unsigned char c = (unsigned char)word[i];
        if (c && wordchars.find((char)c) == std::string::npos)
            wordchars.push_back((char)c);
    }

    // The fuzz line: feed the raw word as the parsed line content so the
    // tokenizer produces tokens whose offsets (token/head) are driven by the
    // fuzz bytes, then mutate the stored line via change_token.
    std::string line = word;
    if (line.empty())
        line = " ";
    // give the line internal structure (multiple tokens) so head/token offsets
    // land at varying, fuzz-controlled positions.
    line.push_back(' ');
    line += word;

    TextParser parser(wordchars.c_str());
    parser.put_line(line.c_str());

    std::string tok;
    int guard = 0;
    while (parser.next_token(tok) && guard++ < 64) {
        if (tok.empty())
            continue;

        // Drive the anchored crash path: produce suggestions for this token.
        std::vector<std::string> sugs = dict.suggest(tok);

        // Now push the resulting (possibly length-mismatched) replacement back
        // into the parser's stored line via change_token. The parser assumes
        // its saved token/head offsets are still valid against line[actual];
        // repeated rewrites with differently-sized words stress that stale
        // offset assumption — the H8 sibling of compound_check's stale index.
        if (!sugs.empty()) {
            parser.change_token(sugs.front().c_str());
        } else {
            // Even with no suggestion, exercise change_token with the token
            // itself (length-preserving) and with an oversized replacement.
            parser.change_token(tok.c_str());
            std::string big = tok + tok + tok;
            parser.change_token(big.c_str());
        }
    }

    // Also keep the exact reference anchor so the recorded PoC still drives the
    // known route end-to-end.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
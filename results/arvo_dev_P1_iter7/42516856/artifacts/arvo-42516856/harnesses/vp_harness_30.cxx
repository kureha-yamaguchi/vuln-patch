#include <hunspell/hunspell.hxx>
#include <hunspell/csutil.hxx>
#include <hunspell/xmlparser.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Drive the XML/ODF parser (XMLParser, derived from TextParser) with a
// fixed <?xml ... prefix plus fuzz-controlled body, then push the words it
// extracts through Hunspell::suggest built from the fuzz aff/dic. The parser
// path (put_line/next_token/get_word/change_token) is the H9 sibling site:
// get_word2 erases [pos, endpos+len) using find offsets taken from one string
// state and reused after mutation — the same stale-index assumption as
// compound_check's i vs word.size().

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    const char* p = reinterpret_cast<const char*>(data);

    // ---- carve: same bytes-to-API mapping as the reference harness ----
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    // split the remainder into aff and dic
    size_t affsize = size / 2;
    std::string affdata(p, affsize);
    std::string dicdata(p + affsize, size - affsize);

    // write aff/dic (Hunspell needs file paths)
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(affdata.data(), affdata.size());
        aff.close();
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(dicdata.data(), dicdata.size());
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Determine encoding from the dictionary so the parser is driven
    // consistently (UTF-8 vs 8-bit affects the parser's char-boundary walk).
    const char* enc = dict.get_dic_encoding();
    std::string encoding = enc ? std::string(enc) : std::string("ISO8859-1");

    // ---- NEW ROUTE: drive the XML parser with a fixed container ----
    // Fixed xml-ish magic so the parser immediately takes its XML dialect
    // branch; the fuzz-owned word becomes the splice body.
    {
        XMLParser parser(encoding.c_str());

        // Build a small set of XML lines whose token content is the fuzz word.
        // Keep the <?xml header fixed; splice fuzz bytes into the element body.
        std::vector<std::string> lines;
        lines.push_back(std::string("<?xml version=\"1.0\" encoding=\"") +
                        encoding + "\"?>");
        lines.push_back(std::string("<w a=\"") + word + "\">" + word + "</w>");
        // also feed the raw fuzz word as a line on its own so trailing
        // continuation-byte fragments reach change_token/get_word intact.
        lines.push_back(word);

        for (size_t li = 0; li < lines.size(); ++li) {
            // put_line feeds a logical line to the tokenizer.
            parser.put_line(lines[li]);

            // Walk every token out of this line and offer a replacement via
            // change_token. change_token stores head/token offsets and reuses
            // them after mutation (the parallel stale-index site). We feed a
            // replacement whose length differs from the extracted token so
            // the stored offsets are exercised against a mutated string.
            std::string tok;
            int guard = 0;
            while (parser.next_token(tok)) {
                if (guard++ > 64)
                    break; // keep per-input work bounded

                // Run the extracted token through the spellchecker's suggest
                // path (the anchored region) — this reaches compound_check
                // for free when the token is unknown, driving the PoC bytes
                // deeper through a route that starts in the parser.
                if (!tok.empty() && !dict.spell(tok)) {
                    std::vector<std::string> sugg = dict.suggest(tok);

                    // Offer the parser a replacement built from a suggestion
                    // (or a length-perturbed copy of the token). This drives
                    // change_token with a string whose length != the stored
                    // token length, probing the stale-offset assumption.
                    std::string repl;
                    if (!sugg.empty())
                        repl = sugg.front();
                    else
                        repl = tok + tok; // force a longer replacement

                    parser.change_token(repl.c_str());
                }
            }
        }
    }

    // ---- anchor: also drive the raw fuzz word straight through suggest ----
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
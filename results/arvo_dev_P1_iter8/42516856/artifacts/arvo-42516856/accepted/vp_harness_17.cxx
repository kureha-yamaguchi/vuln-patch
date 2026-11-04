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

// H9 route: open a NEW path into the region through the simplified XML /
// tokenized public API (spellml / get_word2 / analyze / generate / add) rather
// than the plain suggest path the PoC originally walked. We keep the reference
// harness's bytes->files mapping so the recorded PoC remains a valid seed, but
// we drive the parsed dictionary state through public entry points that no
// accepted harness in this set calls, feeding XML-tokenized and dynamically
// added words so the fuzzer explores sibling offset/index arithmetic.

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // --- Same bytes->API mapping as the reference harness ---
    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", p, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", p + affsize, dicsize);

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // --- NEW ROUTE 1: simplified XML / tokenized API (spellml / get_word2) ---
        // suggest_internal routes any word starting with the XML magic into
        // spellml(), which does find/erase offset arithmetic on positions
        // assumed in-bounds (the H9 sibling assumption). Build the XML
        // container ourselves and splice the fuzzed word into the <word> field
        // so the fuzzer starts inside that dialect.
        {
            std::string xml =
                "<?xml?><query type=\"analyze\"><word>";
            xml += word;
            xml += "</word></query>";
            // This dispatches into HunspellImpl::spellml / get_xml_* parsing.
            std::vector<std::string> sx = dict.suggest(xml);
            (void)sx;
        }
        {
            std::string xml =
                "<?xml?><query type=\"stem\"><word>";
            xml += word;
            xml += "</word></query>";
            std::vector<std::string> sx = dict.suggest(xml);
            (void)sx;
        }
        {
            std::string xml =
                "<?xml?><query type=\"generate\"><word>";
            xml += word;
            xml += "</word><word>";
            // feed a second word fragment carved from the dictionary payload
            if (dicsize > 0) {
                size_t frag = dicsize < 16 ? dicsize : 16;
                xml.append(p + affsize, frag);
            }
            xml += "</word></query>";
            std::vector<std::string> sx = dict.suggest(xml);
            (void)sx;
        }

        // --- NEW ROUTE 2: analyze / stem / generate public entry points ---
        // These tokenize the word through the affix/compound machinery via a
        // different caller chain than suggest, exercising the same unchecked
        // index helpers on generated token substrings.
        {
            std::vector<std::string> a = dict.analyze(word);
            (void)a;
            std::vector<std::string> s = dict.stem(word);
            (void)s;
        }

        // --- NEW ROUTE 3: dynamic add_with_affix / add then re-run ---
        // Adding a word (carved from the dic payload) mutates the hash table and
        // affix state; a following suggest drives compound_check over a word
        // whose length relationship to the newly added stem differs from the
        // static load, probing the cmin/cmax index assumption along a path the
        // static-dictionary PoC did not reach.
        if (dicsize >= 2) {
            size_t stemlen = (size_t)(unsigned char)p[affsize] % (dicsize - 1) + 1;
            if (stemlen > dicsize - 1) stemlen = dicsize - 1;
            std::string stem(p + affsize + 1, stemlen);
            // strip embedded NULs / newlines so add() gets a plausible token
            for (size_t i = 0; i < stem.size(); ++i)
                if (stem[i] == '\0' || stem[i] == '\n' || stem[i] == '\r')
                    stem[i] = 'a';
            if (!stem.empty()) {
                dict.add(stem);
                if (!dict.spell(word)) {
                    std::vector<std::string> s = dict.suggest(word);
                    (void)s;
                }
            }
        }

        // --- ANCHOR: the original path, last, so on the FIXED build the new
        // routes above have already run and been explored. On the vulnerable
        // build the recorded PoC still reproduces here. ---
        if (!dict.spell(word)) {
            std::vector<std::string> s = dict.suggest(word);
            (void)s;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
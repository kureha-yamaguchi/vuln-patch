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

// H4 route: exercise free_table()'s alias-sharing ownership assumption via a
// DIFFERENT public entry point than the accepted set. We construct Hunspell from
// fuzzed aff/dic (same byte mapping as the reference harness so the recorded PoC
// stays a valid seed), then drive the parsed flag/alias state through
// Hunspell::spellml() -- the XML spell-check entry point no accepted harness
// touches -- and through suffix_suggest(). Both re-enter the hash manager and
// walk the (possibly sentinel-bearing, alias-shared) flag vectors before the
// destructor's free_table() / ~HashMgr() sequence fires the double free.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // first byte = word length, exactly as the reference harness
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Build the aff/dic containers in the harness, splicing fuzz bytes into
    // the fields that matter. We keep the reference harness's split so the PoC
    // (which carries its own "FLAG num / AF ..." aff text) is preserved, but we
    // additionally guarantee the num-flag dialect header is present so the
    // fuzzer starts inside the alias/sentinel branch rather than hunting for it.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    std::string affbytes(data, affsize);
    std::string dicbytes(data + affsize, dicsize);

    // If the fuzzed aff doesn't already declare a FLAG mode, prepend one so the
    // decode_flags num/long branches (where 65511 == ONLYUPCASEFLAG originates)
    // are reachable. We only prepend; we never overwrite fuzzer-chosen content.
    std::string aff;
    if (affbytes.find("FLAG") == std::string::npos) {
        aff = "FLAG num\n";
    }
    aff += affbytes;

    // Write the containers to temp files (the only construction path the public
    // Hunspell ctor exposes).
    {
        std::ofstream aout("/tmp/h4.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aout.write(aff.data(), aff.size());
    }
    {
        std::ofstream dout("/tmp/h4.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dout.write(dicbytes.data(), dicbytes.size());
    }

    Hunspell dict("/tmp/h4.aff", "/tmp/h4.dic");

    // --- NEW ROUTE: public entry points not called by the accepted set. ---

    // get_dic_encoding touches the parsed aff config; harmless warm-up.
    const char* enc = dict.get_dic_encoding();

    // Build an XML spell request wrapping the fuzzed word. spellml() parses this
    // and runs spell/suggest internally, re-entering the hash manager and
    // walking flag vectors that may share alias pointers carrying the sentinel.
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"";
    xml += (enc && enc[0]) ? enc : "UTF-8";
    xml += "\"?>\n"
           "<query type=\"check\">\n"
           "  <word>";
    for (char c : word) {
        // minimal XML escaping so malformed bytes don't just bail the parser;
        // the point is to reach the engine, not to test XML robustness.
        if (c == '<') xml += "&lt;";
        else if (c == '>') xml += "&gt;";
        else if (c == '&') xml += "&amp;";
        else xml += c;
    }
    xml += "</word>\n"
           "</query>\n";

    // Primary new route into the region.
    std::vector<std::string> ml = dict.spellml(xml);

    // Also issue a suffix_suggest, another public entry that exercises the
    // affix/flag machinery against the (aliased) hash entries.
    std::vector<std::string> sfx = dict.suffix_suggest(word);

    // Metamorphic oracle: spell() must agree with itself across repeated calls
    // on the same immutable dictionary state. A fix that silently corrupts flag
    // ownership could make a second query disagree without crashing.
    bool s1 = dict.spell(word);
    bool s2 = dict.spell(word);
    if (s1 != s2) {
        fprintf(stderr,
                "[oracle:spell-nondeterminism] spell(word) disagreed with itself\n");
        std::abort();
    }

    // Keep the engine working so the (possibly shared) alias vectors are live at
    // destruction, where free_table()/~HashMgr() perform the ownership-based
    // deletes that are the root cause.
    if (!s1) {
        std::vector<std::string> sg = dict.suggest(word);
        (void)sg;
    }

    (void)ml;
    (void)sfx;

    // Destruction here drives HashMgr::free_table() -> ~HashMgr() along a path
    // seeded by the spellml/suffix_suggest traversal above.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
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

// Build an aff file that forces the AM morphological alias dialect, splicing
// fuzz-controlled bytes into the AM count and AM entry fields so the fuzzer
// starts inside parse_aliasm() instead of discovering it from scratch.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve controlling fields explicitly, giving libFuzzer the full range.
    // am_count: the DECLARED AM alias count. Do NOT clamp to a "safe" value;
    // a mismatch between declared count and parsed lines is exactly what H3/H4
    // exercise (count-vs-contents assumption in parse_aliasm()).
    int am_count = (int)(int8_t)data[0];        // may be negative / huge-ish
    uint8_t n_lines = data[1];                  // how many AM lines we emit
    uint8_t flagmode = data[2];                 // pick flag dialect
    uint8_t morph_idx = data[3];                // AM index referenced by dic word

    const uint8_t *payload = data + 4;
    size_t paylen = size - 4;

    // Split remaining payload into morph-string chunk and word chunk.
    size_t morphlen = paylen / 2;
    std::string morphblob((const char*)payload, morphlen);
    std::string wordblob((const char*)(payload + morphlen), paylen - morphlen);

    // Compose the aff content. Fixed header selects the dialect; AM table is
    // the variant container.
    std::ostringstream aff;

    // Select a flag-encoding dialect from fuzz byte (default byte / num / long / UTF-8).
    switch (flagmode & 3) {
        case 0: /* default byte flags, no FLAG line */ break;
        case 1: aff << "FLAG num\n"; break;
        case 2: aff << "FLAG long\n"; break;
        case 3: aff << "FLAG UTF-8\n"; aff << "SET UTF-8\n"; break;
    }

    // Declared AM count (the field whose relation to contents the fix must check).
    aff << "AM " << am_count << "\n";

    // Emit n_lines AM entries. These may be fewer or more than am_count.
    for (uint8_t i = 0; i < n_lines; ++i) {
        // Carve a small slice of the morph blob per line.
        std::string piece;
        if (!morphblob.empty()) {
            size_t off = (size_t)i * 3 % morphblob.size();
            size_t len = 1 + (morphblob[off] & 7);
            piece = morphblob.substr(off, len);
        }
        // Strip embedded newlines so each AM stays one line.
        for (char &c : piece)
            if (c == '\n' || c == '\r') c = '_';
        // A well-formed morph field looks like "po:prefix"; keep it loose so
        // the fuzzer can also produce malformed ones.
        aff << "AM " << (piece.empty() ? std::string("po:x") : piece) << "\n";
    }

    // Also throw in an AF table sometimes so aliasf[] and aliasm[] coexist,
    // widening coverage of the shared ownership assumption.
    if (flagmode & 4) {
        aff << "AF 1\n";
        aff << "AF A\n";
    }

    // Write aff/dic/word files (same byte->file mapping style as the reference
    // harness, so the recorded PoC remains a valid seed).
    {
        std::ofstream a("/tmp/test.aff",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string affstr = aff.str();
        a.write(affstr.data(), (std::streamsize)affstr.size());
    }

    // Build the dic: first line is entry count, then a word that references a
    // morphological alias index (the AM mechanism). The index is fuzz-chosen
    // and NOT bounds-clamped, so stale/out-of-range aliasm[] references are
    // reachable.
    {
        std::ostringstream dic;
        dic << "2\n";
        // Word with an inline morphological alias reference. In hunspell dic
        // format a trailing numeric field after the morph separator can be an
        // AM index when AM aliases are declared.
        std::string w = wordblob;
        for (char &c : w)
            if (c == '\n' || c == '\r' || c == '\t' || c == ' ') c = 'x';
        if (w.empty()) w = "test";
        if (w.size() > 40) w.resize(40);

        // Reference the AM index via a numeric morphological field.
        dic << w << "\t" << (int)morph_idx << "\n";
        // A second plain word to populate the hash table so free_table walks it.
        dic << w << "er\n";

        std::ofstream d("/tmp/test.dic",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string dicstr = dic.str();
        d.write(dicstr.data(), (std::streamsize)dicstr.size());
    }

    // Construct the dictionary: this parses the AM table (parse_aliasm) and
    // builds hash entries whose morph/astr pointers may borrow from aliasm[].
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Drive the parsed state through the morphological entry points that touch
    // aliasm-derived data BEFORE destruction. These (analyze/stem) are the new
    // route into the region for this harness; on the fixed build the whole
    // body runs and the fuzzer explores from here.
    std::string query = wordblob;
    for (char &c : query)
        if (c == '\n' || c == '\r') c = 'x';
    if (query.empty()) query = "test";
    if (query.size() > 60) query.resize(60);

    std::vector<std::string> ana = dict.analyze(query);
    std::vector<std::string> stems = dict.stem(query);

    // Metamorphic oracle: stem(w) must be derivable from analyze(w). In any
    // correct implementation, if analyze() returns no morphological analyses
    // for a word, stem() cannot invent stems out of nowhere for that same word
    // (stem is built from analyze's results). A non-empty stem set paired with
    // an empty analyze set indicates corrupted alias/morph state rather than a
    // legitimate linguistic result.
    if (ana.empty() && !stems.empty()) {
        fprintf(stderr,
                "[oracle:analyze_stem_disagree] stem() produced %zu results "
                "while analyze() produced none for the same word\n",
                stems.size());
        std::abort();
    }

    // Also exercise a second analyze on a derived word to re-enter the morph
    // alias path, then let the destructor run (reaching ~HashMgr's aliasm loop).
    dict.stem(query + "s");

    // dict goes out of scope here -> Hunspell::~Hunspell -> HunspellImpl -> HashMgr
    return 0;
}
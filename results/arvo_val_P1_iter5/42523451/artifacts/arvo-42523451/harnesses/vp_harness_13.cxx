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
 * H3: HashMgr::parse_aliasf() — AF alias table with a declared count that
 * disagrees with the number of AF lines actually parsed / decoded.
 *
 * Root cause: parse_aliasf() allocates aliasf[] by calling decode_flags for
 * each declared AF line; the declared count (first "AF N") is trusted as the
 * number of real, well-formed entries. If fewer lines are supplied, or lines
 * fail to decode, aliasf[] can hold stale / duplicate / borrowed pointers that
 * free_table() and ~HashMgr both delete -> double free.
 *
 * We build the AF-dialect container in the harness (FLAG num + an AF header
 * whose count the fuzzer controls, followed by fuzzer-controlled AF lines and
 * a dic whose words reference alias indices). The anchor call is simply
 * constructing + destroying a Hunspell on the resulting aff/dic.
 *
 * NEW ROUTE: before the anchor we drive the same parsed state through
 * add_dic() (a public entry point no accepted harness-route here uses to load
 * a *second* AF dictionary into the same HunspellImpl) and through generate(),
 * so that on the fixed build the whole harness runs and explores from there.
 */

// Build an .aff body in AF dialect. The declared count and the AF line bytes
// are carved from the fuzz input and NOT clamped to anything "safe".
static std::string build_aff(int declared_count,
                             const std::vector<std::string>& aflines) {
    std::string aff;
    aff += "FLAG num\n";
    // declared count — fuzzer owns it (may disagree with aflines.size()).
    aff += "AF ";
    char num[32];
    std::snprintf(num, sizeof(num), "%d\n", declared_count);
    aff += num;
    for (const auto& l : aflines) {
        aff += "AF ";
        aff += l;
        aff += "\n";
    }
    return aff;
}

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), static_cast<std::streamsize>(s.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve the controlling fields explicitly.
    // byte 0: declared AF count (signed, so -25 / 0xff style values are reachable)
    int declared_count = static_cast<int>(static_cast<int8_t>(data[0]));
    // byte 1: number of AF lines we will actually emit (mismatch vs count)
    size_t nlines = data[1] % 8;          // 0..7 lines -> count/line mismatch
    // byte 2: a word index to reference an alias in the dic
    unsigned word_alias = data[2];

    const uint8_t* p = data + 3;
    size_t rem = size - 3;

    // Split the remaining bytes into nlines AF-line payloads, letting the
    // fuzzer control the actual (possibly malformed) alias-flag contents.
    std::vector<std::string> aflines;
    aflines.reserve(nlines);
    if (nlines == 0) {
        // keep at least the possibility of zero real lines against count>0
    } else {
        size_t chunk = rem / nlines;
        if (chunk == 0) chunk = 1;
        for (size_t i = 0; i < nlines && (i * chunk) < rem; ++i) {
            size_t off = i * chunk;
            size_t len = (off + chunk <= rem) ? chunk : (rem - off);
            std::string line(reinterpret_cast<const char*>(p + off), len);
            // sanitise newlines inside a line so each stays a single AF line;
            // the flag bytes themselves are left untouched.
            for (char& c : line) {
                if (c == '\n' || c == '\r') c = ' ';
            }
            aflines.push_back(line);
        }
    }

    std::string aff = build_aff(declared_count, aflines);

    // Build a .dic that references alias indices, exercising the astr ->
    // aliasf[] borrowed-pointer sink that free_table later walks.
    std::string dic;
    dic += "3\n";
    // word referencing an alias index controlled by the fuzzer
    {
        char line[64];
        std::snprintf(line, sizeof(line), "alpha/%u\n", (word_alias % 10u) + 1u);
        dic += line;
    }
    // word referencing alias index 1 twice -> potential shared aliasf pointer
    dic += "beta/1\n";
    dic += "gamma/2\n";

    write_file("/tmp/h3.aff", aff);
    write_file("/tmp/h3.dic", dic);

    Hunspell dict("/tmp/h3.aff", "/tmp/h3.dic");

    // NEW ROUTE: drive the same parsed state through additional public API.
    // Load a SECOND AF dictionary into the same HunspellImpl via add_dic().
    // This builds a second HashMgr with its own (possibly mismatched) aliasf[]
    // sharing the same decode path, exercising the container-level destruction.
    write_file("/tmp/h3b.dic", dic);
    dict.add_dic("/tmp/h3b.dic");

    // Exercise entry points that consult the alias-backed flag vectors so, on
    // a fixed build, real work runs over the newly-loaded state.
    std::string w1("alpha");
    std::string w2("beta");
    std::string w3("gamma");

    if (!dict.spell(w1))
        dict.suggest(w1);

    std::vector<std::string> slist;
    dict.analyze(w1);
    dict.stem(w2);

    // generate() — drive alias-backed morphology/flag lookup through another
    // public entry point before destruction.
    dict.generate(w3, w1);

    // add() inserts a runtime word; in AF mode this stresses the same astr
    // ownership decision that free_table relies on.
    dict.add(w1);

    // Destruction of 'dict' here reaches HunspellImpl::~HunspellImpl ->
    // HashMgr::~HashMgr -> free_table() along the AF-count-mismatch path.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
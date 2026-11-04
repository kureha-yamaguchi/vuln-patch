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
 * Root-cause probe for the HashMgr::~HashMgr double-free.
 *
 * The crash originates inside HashMgr::decode_flags() (called from
 * parse_aliasf while parsing the .aff file). On a malformed alias-flag
 * entry the decoder writes a bogus/over-released flag array into the
 * alias table, and the subsequent HashMgr destructor (free_table + the
 * aliasf/aliasm cleanup loops) double-frees it.
 *
 * The reference harness builds /tmp/test.aff and /tmp/test.dic from the
 * fuzzed bytes and constructs a Hunspell. Destruction of that object is
 * where the fault surfaces. We keep that exact bytes->files->Hunspell
 * mapping (so the recorded PoC remains a valid seed), but BEFORE we let
 * the anchored object be destroyed we exercise several additional public
 * entry points on a *separately constructed* dictionary built from the
 * same files, driving more of the parse/query surface that feeds the
 * alias tables. We also construct and destroy a second object to probe
 * re-entrant construction/teardown of the HashMgr alias tables along a
 * different ordering than the single-object path the original PoC took.
 */

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data8, size_t size) {
    const char* data = reinterpret_cast<const char*>(data8);

    if (size < 1)
        return 0;

    // --- same byte carving as the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // ------------------------------------------------------------------
    // EXPLORE FIRST: drive extra public API on a fully-separate object so
    // that this coverage is reached BEFORE the anchored teardown crashes
    // on the vulnerable build. On the fixed build, everything runs.
    //
    // This object parses the same .aff (so decode_flags / parse_aliasf run
    // again), but we push it through additional query paths that the
    // reference harness never calls, and we tear it down here (exercising
    // HashMgr::~HashMgr along a distinct call ordering).
    // ------------------------------------------------------------------
    {
        Hunspell probe("/tmp/test.aff", "/tmp/test.dic");

        // Query entry points that walk the parsed flag/alias structures.
        // Keep the words short and derived from the input so mutations vary
        // the analysed forms.
        std::vector<std::string> probes;
        probes.push_back(word);
        probes.push_back(word + word);
        if (!word.empty())
            probes.push_back(word.substr(0, word.size() / 2));
        probes.push_back(std::string("a"));
        probes.push_back(std::string());

        for (size_t i = 0; i < probes.size(); ++i) {
            const std::string& w = probes[i];

            // spell -> may consult aliasf-decoded flags
            bool ok = probe.spell(w);

            if (!ok) {
                // suggest / analyze / stem all traverse morphological &
                // flag tables built from parse_aliasf / parse_aliasm.
                std::vector<std::string> sug = probe.suggest(w);
                (void)sug;
            }

            std::vector<std::string> ana = probe.analyze(w);
            std::vector<std::string> stems = probe.stem(w);
            std::vector<std::string> sufs = probe.suffix_suggest(w);
            (void)ana;
            (void)stems;
            (void)sufs;

            // Metamorphic oracle: analyze() derives its result from the
            // same morphological alias table that stem() reads. For any
            // correct implementation, if analyze() produced no analyses
            // then stem() must also yield nothing (stems are extracted
            // from analyses). A disagreement means the alias/morph table
            // was corrupted (e.g. the same over-release that feeds the
            // double-free) rather than merely "word unknown".
            if (ana.empty() && !stems.empty()) {
                fprintf(stderr,
                        "[oracle:analyze-stem] stem() returned results with no analyses\n");
                std::abort();
            }
        }

        // probe is destroyed here -> HashMgr::~HashMgr on a path the
        // reference harness does not drive (post-query teardown).
    }

    // ------------------------------------------------------------------
    // Re-entrant construction: build and destroy a second, independent
    // object from the same files. This stresses repeated parse_aliasf /
    // decode_flags runs and their matching destructors in sequence,
    // probing whether the over-release is sensitive to construction
    // order / repetition.
    // ------------------------------------------------------------------
    {
        Hunspell again("/tmp/test.aff", "/tmp/test.dic");
        if (!again.spell(word))
            again.suggest(word);
        // destroyed here
    }

    // ------------------------------------------------------------------
    // ANCHOR LAST: reproduce the original path exactly as the reference
    // harness did. Its destruction is the recorded crash site.
    // ------------------------------------------------------------------
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        if (!dict.spell(word))
            dict.suggest(word);
        // dict destroyed here -> anchored HashMgr::~HashMgr double-free
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
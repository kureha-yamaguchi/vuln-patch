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

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (len)
        f.write(buf, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data_in, size_t size) {
    // Keep the reference harness's bytes-to-API mapping exactly so the
    // recorded PoC remains a valid seed.
    const char* data = reinterpret_cast<const char*>(data_in);

    if (size < 1)
        return 0;

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    write_file("/tmp/test.word", data, wordlen);

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // ---------------------------------------------------------------
    // EXPLORE BEFORE ANCHORING.
    //
    // The root cause lives in alias-flag (AF) parsing: decode_flags()
    // under parse_aliasf() mismanages the flag/alias tables, and the
    // damage only manifests when HashMgr is destroyed. The known crash
    // walks a single Hunspell object's destruction. We first drive the
    // SAME parsed state through other public entry points and through a
    // SECOND, independent object so that, if the fix is incomplete, the
    // fault surfaces along a different path / stack than the PoC's.
    // ---------------------------------------------------------------

    {
        // First object: exercise query/transform APIs that walk the
        // alias tables filled by parse_aliasf before any teardown.
        Hunspell probe("/tmp/test.aff", "/tmp/test.dic");

        // stem / analyze both consult the morphological + flag tables
        // that AF/AM aliasing populated.
        std::vector<std::string> stems = probe.stem(word);
        std::vector<std::string> morph = probe.analyze(word);

        // Metamorphic/consistency oracle: stem() must never claim a
        // stem for a word it also reports as a correct dictionary entry
        // while simultaneously producing NO analysis and NO suggestion
        // path. More importantly, stem output count must be stable when
        // asked twice on the identical, unmutated parsed state --- a
        // relation true of ANY correct implementation. A difference here
        // reveals state corruption in the alias/flag tables (the very
        // tables whose mishandling causes the destructor double-free).
        std::vector<std::string> stems2 = probe.stem(word);
        if (stems.size() != stems2.size()) {
            fprintf(stderr,
                "[oracle:stem-nondeterministic] stem() returned %zu then %zu "
                "for identical state\n",
                stems.size(), stems2.size());
            std::abort();
        }

        std::vector<std::string> morph2 = probe.analyze(word);
        if (morph.size() != morph2.size()) {
            fprintf(stderr,
                "[oracle:analyze-nondeterministic] analyze() returned %zu then "
                "%zu for identical state\n",
                morph.size(), morph2.size());
            std::abort();
        }

        // Exercise runtime mutation of the dictionary, which touches the
        // flag arrays managed by HashMgr. add_with_affix in particular
        // re-enters flag handling for the newly added word.
        if (!word.empty()) {
            probe.add(word);
            probe.add_with_affix(word, word);
            bool after = probe.spell(word);
            // After an explicit add(), spell() must report the word as
            // known. If the flag/alias tables are corrupt this invariant
            // can break --- an oracle no sanitizer checks.
            if (!after) {
                fprintf(stderr,
                    "[oracle:add-then-spell] word added via add() is not "
                    "reported as spelled\n");
                std::abort();
            }
            probe.remove(word);
        }

        // Normal query path too, to mirror the reference harness surface.
        if (!probe.spell(word))
            probe.suggest(word);

        // probe's destructor runs here -> first trip through
        // HashMgr::~HashMgr() along this (stem/analyze/add/remove) path.
    }

    // ---------------------------------------------------------------
    // Load the SAME affix/dic into a second object and additionally
    // chain-load the dic as an auxiliary dictionary. add_dic() creates
    // an extra HashMgr inside the same HunspellImpl, so teardown walks
    // m_HMgrs with MORE than one entry --- a destructor loop the single
    // -object PoC never exercises. If the alias-table double-free root
    // cause generalises, this hits HashMgr::~HashMgr() at a different
    // index of the m_HMgrs vector, a sibling stack.
    // ---------------------------------------------------------------
    {
        Hunspell second("/tmp/test.aff", "/tmp/test.dic");
        second.add_dic("/tmp/test.dic");

        // Re-run flag-consuming queries on the multi-HashMgr object.
        second.spell(word);
        second.stem(word);
        second.analyze(word);
        second.suggest(word);

        // second's destructor (and its multiple HashMgrs) tears down here.
    }

    // ---------------------------------------------------------------
    // ANCHOR LAST: reproduce the reference harness's exact call shape,
    // so the recorded PoC still reaches the originally-reported
    // destruction path after everything above has run.
    // ---------------------------------------------------------------
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        if (!dict.spell(word))
            dict.suggest(word);
        // dict destroyed here -> original HashMgr::~HashMgr() path.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
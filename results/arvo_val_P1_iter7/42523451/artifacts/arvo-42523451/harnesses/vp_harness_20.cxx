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

// H4: HashMgr::free_table alias-sharing ownership test.
//
// Root cause: free_table() deletes an entry's astr whenever
// TESTAFF(astr, ONLYUPCASEFLAG) holds, treating the sentinel as proof of
// private ownership -- even when the pointer is a shared alias (aliasf[]).
// The parser fix (if any) sat in decode_flags; free_table's ownership test
// was NOT changed. Any runtime route that installs a hentry sharing a
// sentinel-bearing alias pointer still double-frees.
//
// New route vs. earlier harnesses:
//   * drives the fuzzed aff/dic state through Hunspell::add() (runtime word
//     insertion) and an *idempotence oracle* no sanitizer performs:
//     a word just added via add() must subsequently spell() as correct.
//   * installs a SECOND HashMgr via add_dic so the ~HunspellImpl loop
//     destroys multiple instances, each running free_table over the same
//     sentinel-bearing alias table.
//
// Anchor preserved: same first-byte-is-wordlen layout, same split of the
// remainder into .aff / .dic written verbatim, so the recorded PoC remains
// a valid seed.

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path,
        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* udata, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(udata);

    // first byte = word length (same mapping as the reference harness)
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    write_file("/tmp/test.word", data, wordlen);

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split remainder into aff + dic, verbatim (anchor mapping)
    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // Construct from the fuzzed aff/dic -- parses FLAG/AF, builds the
    // alias table whose vectors may contain ONLYUPCASEFLAG (65511).
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: install a second HashMgr over the same aff. This re-parses
    // the alias table into a distinct instance; ~HunspellImpl destroys both,
    // so free_table's ownership test runs over sentinel-bearing alias
    // vectors in more than one HashMgr.
    dict.add_dic("/tmp/test.dic");

    // Drive the fuzzed state through runtime word insertion (add()).
    // add() builds / shares flag vectors; this is the ownership path
    // free_table's assumption governs. The fuzzer owns `word`.
    int add_rc = dict.add(word);

    // Metamorphic / invariant oracle (no sanitizer checks this):
    // for ANY correct implementation, a word successfully added at runtime
    // must subsequently be reported as correctly spelled. A mismatch means
    // the flag-vector / alias ownership bookkeeping diverged -- the same
    // confusion that underlies the double-free symptom, surfaced before any
    // crash.
    if (add_rc == 0 && !word.empty()) {
        bool ok = dict.spell(word);
        if (!ok) {
            fprintf(stderr,
                "[oracle:add-then-spell] add() reported success but spell() "
                "rejects the just-added word\n");
            std::abort();
        }
    }

    // Also exercise the generic path so mutations keep exploring the parser
    // state (does not itself add the double-free route).
    if (!dict.spell(word))
        dict.suggest(word);

    // Re-entrant insertion of a second word carved from the aff bytes keeps
    // the runtime ownership path busy before destruction.
    if (affsize > 0) {
        std::string w2(data, affsize > 8 ? 8 : affsize);
        // strip embedded NULs / newlines so it is a plausible word
        std::string clean;
        for (char c : w2) {
            if (c != '\0' && c != '\n' && c != '\r')
                clean.push_back(c);
        }
        if (!clean.empty()) {
            int rc2 = dict.add(clean);
            if (rc2 == 0 && !dict.spell(clean)) {
                fprintf(stderr,
                    "[oracle:add-then-spell-2] add() reported success but "
                    "spell() rejects the just-added word\n");
                std::abort();
            }
        }
    }

    // destruction of `dict` runs ~HunspellImpl -> ~HashMgr (x2 via add_dic)
    // -> free_table over the shared sentinel alias vectors.
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
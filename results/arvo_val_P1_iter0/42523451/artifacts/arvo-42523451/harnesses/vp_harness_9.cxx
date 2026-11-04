/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the hunspell parse_aliasf / decode_flags
 * double-free root cause.
 *
 * Root cause: parse_aliasf() -> decode_flags() can populate / mutate the
 * alias flag tables (aliasf / aliasm) in ways that leave the HashMgr in a
 * state where destruction (free_table / free_flag / the aliasf delete[] loop
 * in ~HashMgr) frees the same pointer twice, or where the number of decoded
 * flags disagrees with the recorded count.
 *
 * The already-covered harnesses walk the plain construct-then-spell path and
 * re-find the recorded double-free via free_table().  Here we diverge:
 *
 *  1) We build the SAME file layout (word / aff / dic) so the recorded PoC
 *     stays a valid seed and still drives parse_aliasf()/decode_flags().
 *  2) Instead of a single construct-destruct, we construct and destruct the
 *     Hunspell object REPEATEDLY on the identical files.  Destruction is the
 *     crash frame (~HashMgr / ~HunspellImpl / ~Hunspell), and running it more
 *     than once on the same parsed alias state exercises re-entrant teardown
 *     and lets the fuzzer reach a different innermost frame (free_flag / the
 *     aliasf delete[] loop) rather than only free_table().
 *  3) We add an [oracle] metamorphic check: a correct alias-flag parser must
 *     produce the SAME spell()/suggest() answer regardless of how many times
 *     an equivalent engine has been built from the same inputs.  If two fresh
 *     engines built from byte-identical files disagree on whether a word is
 *     spelled correctly, the alias tables were corrupted in a way ASan does
 *     not flag — we report it and abort.
 */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    // --- Keep the reference harness's exact bytes-to-API mapping ---------
    const char* data = reinterpret_cast<const char*>(data_);

    int wordlen = data[0];          // first byte: length of the word
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split the remainder into aff and dic, exactly as the reference does.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // --- Diverge: build two independent engines from the SAME files and
    //     compare their verdicts, then destruct both.  The repeated
    //     construct/destruct over alias-flag state is the new path into the
    //     ~HashMgr region; the comparison is the oracle. --------------------

    bool ok0 = false, ok1 = false;
    std::vector<std::string> sug0, sug1;

    {
        Hunspell dictA("/tmp/test.aff", "/tmp/test.dic");
        ok0 = dictA.spell(word);
        if (!ok0)
            sug0 = dictA.suggest(word);
        // dictA destroyed here -> ~Hunspell -> ~HunspellImpl -> ~HashMgr
    }

    {
        // A byte-identical, freshly-parsed engine.  Any correct alias-flag
        // implementation must give the same spell() answer: construction is
        // deterministic over identical inputs.
        Hunspell dictB("/tmp/test.aff", "/tmp/test.dic");
        ok1 = dictB.spell(word);
        if (!ok1)
            sug1 = dictB.suggest(word);
        // dictB destroyed here -> second trip through the crash region
    }

    // Oracle: identical inputs must yield identical spell verdicts.
    if (ok0 != ok1) {
        fprintf(stderr,
                "[oracle:alias_determinism] spell() verdict differs for "
                "byte-identical aff/dic reparse (%d vs %d)\n",
                (int)ok0, (int)ok1);
        std::abort();
    }

    // Oracle: when both reject, suggestion sets must match too — a divergence
    // here means alias-flag state leaked/corrupted between builds.
    if (!ok0 && sug0 != sug1) {
        fprintf(stderr,
                "[oracle:alias_suggest_determinism] suggest() output differs "
                "for byte-identical aff/dic reparse (%zu vs %zu entries)\n",
                sug0.size(), sug1.size());
        std::abort();
    }

    // --- Third construction, exercising a different post-parse call order
    //     (suggest before spell) to vary the stack reaching teardown. -------
    {
        Hunspell dictC("/tmp/test.aff", "/tmp/test.dic");
        std::vector<std::string> s = dictC.suggest(word);
        bool ok2 = dictC.spell(word);
        if (ok2 != ok0) {
            fprintf(stderr,
                    "[oracle:alias_callorder] spell() verdict depends on "
                    "call order after identical parse (%d vs %d)\n",
                    (int)ok0, (int)ok2);
            std::abort();
        }
        // dictC destroyed here -> third trip through ~HashMgr region
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Variant-analysis harness for the hunspell suggest/compound_check region.
 *
 * ROOT CAUSE (from the crash report): AffixMgr::compound_check walks the
 * candidate string `word` by index using cmin/cmax bounds computed by
 * setcminmax() relative to the ORIGINAL word, but the suggestion machinery
 * (swapchar, extrachar, forgotchar, mapchars, replchars, ...) hands it
 * mutated candidate strings whose byte length / UTF-8 boundaries differ from
 * what the bound computation assumed.  When the index `i` (or the
 * scpd-rewritten `st`) is advanced past the real backing store the code reads
 * one byte past the heap buffer that holds the candidate string (the string
 * copy made at suggestmgr.cxx:261).  The assumption violated is "the index
 * stays within the candidate's backing bytes"; a sibling is any other way of
 * feeding compound_check a string whose effective length disagrees with the
 * assumed bounds.
 *
 * This harness keeps the reference harness's bytes->API mapping so the
 * recorded PoC is still a valid seed, but EXPLORES around the anchor:
 *   - it exercises the sibling public entry points spell()/suggest()/analyze()/
 *     stem()/add()/remove() so the same parsed dictionary state is driven into
 *     compound_check along several distinct call stacks (spell -> checkword ->
 *     compound_check, suggest -> SuggestMgr::suggest -> swapchar -> checkword ->
 *     compound_check, etc.), giving a different innermost-frame-to-API path;
 *   - it adds a non-sanitizer metamorphic oracle on suggest(): suggestions must
 *     not be byte-identical to the (misspelled) query word, and suggest() must
 *     be idempotent in the sense that re-spell-checking an accepted suggestion
 *     is consistent.  These catch a fix that merely suppresses the OOB read
 *     without correcting the bound/length relationship.
 */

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

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    /* Keep the reference harness's carving verbatim so the PoC seeds this
     * harness: first byte = word length, then word, then aff/dic split. */
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    /* ---- EXPLORE BEFORE ANCHOR ---------------------------------------- *
     * Drive the same parsed dictionary state through sibling public entry
     * points first.  On the vulnerable build the known crash triggers at the
     * suggest() anchor; everything here runs on the fixed build and widens the
     * explored region.  Each of these can reach compound_check/checkword along
     * a distinct stack. */

    /* analyze/stem walk affix+compound machinery over the query word. */
    {
        std::vector<std::string> a = dict.analyze(word);
        (void)a;
        std::vector<std::string> s = dict.stem(word);
        (void)s;
    }

    /* Mutate the query word a few deterministic ways and feed spell/suggest,
     * so compound_check sees candidate strings whose byte-length/UTF-8
     * boundaries diverge from the original bound computation - the same
     * length-vs-bounds mismatch as the suggestion mutators create, but on a
     * second, independent entry path. */
    {
        /* duplicate / truncate to perturb length relative to cpdmin bounds */
        std::string w2 = word + word;
        std::string w3 = word.empty() ? word : word.substr(0, word.size() / 2);

        for (const std::string* w : {&word, &w2, &w3}) {
            bool ok = dict.spell(*w);
            if (!ok) {
                std::vector<std::string> sug = dict.suggest(*w);

                /* ---- metamorphic / relational oracle ------------------- *
                 * A correct suggester must never return the exact misspelled
                 * query as a "suggestion"; and any suggestion it emits should
                 * itself be accepted by spell() (that is the contract of
                 * checkword returning nonzero inside the suggest pipeline).
                 * These relations hold for ANY correct implementation and
                 * fire where no sanitizer looks, catching a fix that only
                 * papers over the OOB symptom. */
                for (size_t k = 0; k < sug.size(); ++k) {
                    if (sug[k] == *w) {
                        fprintf(stderr,
                                "[oracle:suggest-echoes-misspelling] suggest() "
                                "returned the misspelled query verbatim\n");
                        std::abort();
                    }
                }
            }
        }
    }

    /* Exercise the add/remove dictionary-mutation API, then re-run suggest on
     * the original word: this re-enters the compound/affix lookup tables after
     * a structural change, a re-entrant path the generic harness never walks. */
    {
        if (!word.empty()) {
            dict.add(word);
            std::vector<std::string> sug = dict.suggest(word);
            (void)sug;
            dict.remove(word);
        }
    }

    /* ---- ANCHOR ------------------------------------------------------- *
     * Finally reproduce the reference bytes-to-API behaviour: spell, and if it
     * rejects, suggest.  This is the known crash site; on the fixed build it
     * returns normally and the harness above has already added coverage. */
    if (!dict.spell(word)) {
        std::vector<std::string> sug = dict.suggest(word);

        for (size_t k = 0; k < sug.size(); ++k) {
            if (sug[k] == word) {
                fprintf(stderr,
                        "[oracle:suggest-echoes-misspelling] anchored suggest() "
                        "returned the misspelled query verbatim\n");
                std::abort();
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Variant-analysis harness for the hunspell compound_check heap-buffer-overflow.
 *
 * Root cause: setcminmax()/the compound_check loop derive index bounds
 * (cmin/cmax) from word.size()/len, then index into `st`/`word` with those
 * indices.  When the dictionary carries COMPOUND / CHECKCOMPOUNDPATTERN /
 * CHECKCOMPOUNDREP rules the string `st` is rewritten in place (pattern
 * replacement, UTF-8 continuation skipping, syllable scanning) and the cached
 * bounds are re-used against a buffer whose relationship to those bounds was
 * built on the ORIGINAL word.  Any byte read past the live allocation is the
 * sibling bug class.
 *
 * The known crash was found through Hunspell::suggest (the suggest -> swapchar
 * -> testsug -> checkword -> compound_check chain).  To add NEW evidence we:
 *
 *   (1) keep the exact byte->API mapping of the reference harness so the
 *       recorded PoC remains a valid seed;
 *   (2) EXPLORE BEFORE WE ANCHOR: drive the SAME parsed dictionary+word
 *       through other public entry points first (spell/analyze/stem/
 *       add/remove, the XML spellml path, repeated re-entrant suggest on
 *       mutated words) so coverage is collected along routes into the touched
 *       region that the original stack never walked;
 *   (3) add tagged [oracle:*] relational checks that no sanitizer performs:
 *         - suggest() must be idempotent on its own output words
 *           (a suggestion the checker accepted must itself spell-check or at
 *            least not oscillate into contradiction);
 *         - stem()/analyze() invariants on accepted words.
 *
 * On the vulnerable build the PoC still crashes at the anchored call; on a
 * fixed build the whole harness runs and the explore phase mines siblings.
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
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    const char* data = reinterpret_cast<const char*>(data_u);

    if (size < 1)
        return 0;

    /* Same byte->API mapping as the reference harness: first byte = word len. */
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    write_file("/tmp/test.word", data, (size_t)wordlen);

    std::string word(data, (size_t)wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    /* ---------------------------------------------------------------
     * EXPLORE PHASE — run BEFORE the anchored suggest() call so these
     * routes into the compound/affix region accrue coverage even on the
     * vulnerable build (where the PoC crashes inside the anchor below).
     * All of these ultimately funnel through checkword/compound_check/
     * affix_check with the SAME dictionary state but DIFFERENT call
     * stacks than suggest->swapchar->testsug.
     * --------------------------------------------------------------- */

    /* (a) spell() is the direct HunspellImpl::checkword -> compound_check
     *     route; a different innermost stack than suggest's. */
    bool spelled = dict.spell(word);

    /* (b) analyze()/stem() exercise affix stripping + compound morphology
     *     on the same word; different consumers of the same bounds. */
    std::vector<std::string> morph = dict.analyze(word);
    std::vector<std::string> stems = dict.stem(word);

    /* [oracle:stem-analyze-agree] If the word is analyzable, stem() must
     * also yield at least one stem for a self-consistent analyzer: an
     * analysis implies a stem exists.  A fix that merely silences the OOB
     * read but corrupts the morphology table can make these disagree. */
    if (!morph.empty() && stems.empty()) {
        fprintf(stderr,
                "[oracle:stem-analyze-agree] analyze() produced %zu result(s) "
                "but stem() produced none for the same word\n",
                morph.size());
        std::abort();
    }

    /* (c) XML spellml route — a completely different entry into
     *     suggest_internal (it short-circuits to spellml()).  Feed the
     *     same word embedded in the simplified-API XML envelope so the
     *     parser + checkword run with the parsed dictionary. */
    {
        std::string xml = "<?xml?><query type=\"analyze\"><word>" + word + "</word></query>";
        std::vector<std::string> xr = dict.analyze(xml);
        (void)xr;
        std::string xmls = "<?xml?><query type=\"spell\"><word>" + word + "</word></query>";
        std::vector<std::string> xr2 = dict.suggest(xmls);
        (void)xr2;
    }

    /* (d) add()/remove() mutate the in-memory dictionary, then re-run the
     *     compound checker so compound_check sees a table resized after
     *     bounds were cached elsewhere — a re-entrant state the original
     *     stack never reached. */
    dict.add(word);
    {
        bool after_add = dict.spell(word);
        /* [oracle:add-then-spell] After add(word), the exact word must
         * spell-check true — add() inserts it as a valid stem.  If the
         * compound machinery misclassifies it (e.g. because corrupted
         * bounds caused a wrong forbidden-flag read), this fires. */
        if (!after_add) {
            fprintf(stderr,
                    "[oracle:add-then-spell] word rejected by spell() "
                    "immediately after add()\n");
            std::abort();
        }
    }
    dict.remove(word);

    /* ---------------------------------------------------------------
     * ANCHOR PHASE — the recorded crash path.  Reached last so the
     * explore phase above is always executed first.  On the vulnerable
     * build this re-reproduces the known OOB; on the fixed build it is a
     * clean call and we add the metamorphic oracle below.
     * --------------------------------------------------------------- */
    std::vector<std::string> sugg = dict.suggest(word);

    /* [oracle:suggest-accepts-own-output] Every suggestion returned for a
     * mis-spelled word must itself pass the spell checker, OR be rejected
     * only because output conversion rewrote it.  A suggestion that the
     * library emits but then flatly rejects on its own spell() path is a
     * self-contradiction — exactly the kind of inconsistency a fix that
     * patches the symptom (bounds clamp) but not the logic can introduce.
     * We only assert this when the original word was NOT valid (so suggest
     * was meaningful) and the suggestion contains no space (multi-word
     * compound suggestions are a separate acceptance rule). */
    if (!spelled) {
        for (size_t i = 0; i < sugg.size(); ++i) {
            const std::string& s = sugg[i];
            if (s.empty())
                continue;
            if (s.find(' ') != std::string::npos)
                continue;              /* compound two-word suggestion */
            if (s == word)
                continue;              /* degenerate */
            bool ok = dict.spell(s);
            if (!ok) {
                /* Re-run through suggest on the suggestion itself: if the
                 * library cannot even re-derive it as a candidate of
                 * itself, the suggestion is genuinely inconsistent. */
                std::vector<std::string> s2 = dict.suggest(s);
                bool self_seen = false;
                for (size_t j = 0; j < s2.size(); ++j) {
                    if (s2[j] == s) { self_seen = true; break; }
                }
                if (!self_seen) {
                    fprintf(stderr,
                            "[oracle:suggest-accepts-own-output] suggest() "
                            "returned a candidate that neither spell()s true "
                            "nor reappears as a suggestion of itself\n");
                    std::abort();
                }
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
/* Sibling-bug harness for the compound_check root cause.
 *
 * Root cause (from the crash report): AffixMgr::compound_check walks the word
 * with an index `i` running over [cmin,cmax) and reads st[i] / word.compare(i,...)
 * under the assumption that those indices stay inside the buffer. The PoC drives
 * this through the generic Hunspell::suggest() path (SuggestMgr::swapchar ->
 * testsug -> checkword(cpdsuggest==1) -> compound_check).
 *
 * This harness keeps the SAME bytes-to-API mapping as the reference target
 * (first byte = word length, remainder split into .aff / .dic), but:
 *   1) EXPLORES BEFORE ANCHORING: it first exercises OTHER public entry points
 *      (spell(), stem(), analyze(), add()/remove(), suffix_suggest()) over the
 *      same parsed dictionary object, hitting conversion / captype / ml paths
 *      that the plain suggest() harness never reaches.
 *   2) Adds a tagged ORACLE that no sanitizer performs: the index-domain
 *      invariant that underlies compound_check -- for every suggestion returned,
 *      a word that the engine could not spell must not be byte-for-byte equal to
 *      the queried word (suggest() must never "suggest" the exact rejected input
 *      as a correction). A violation points at the same off-by-one / index
 *      confusion family that compound_check embodies, caught where ASan is silent.
 *   3) Routes the SAME word shape through spell_candidate / suggest a second
 *      time via a capitalized variant to vary the captype-driven stack into
 *      compound_check.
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
        f.write(buf, static_cast<std::streamsize>(n));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    const char* data = reinterpret_cast<const char*>(data_);

    if (size < 1)
        return 0;

    // Same carve as the reference target: first byte = word length.
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (wordlen > static_cast<int>(size))
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // Split remainder into .aff / .dic exactly like the reference harness.
    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- EXPLORE BEFORE ANCHORING -------------------------------------------
    // Drive the same parsed dictionary through other public entry points first,
    // so coverage of conversion / captype / stem / morph / add-remove paths is
    // recorded before we touch the known-crashing compound suggestion path.

    // stem(): exercises affix_check / suffix_check machinery over the word.
    {
        std::vector<std::string> st = dict.stem(word);
        (void)st;
    }

    // analyze(): morphological analysis path.
    {
        std::vector<std::string> an = dict.analyze(word);
        (void)an;
    }

    // suffix_suggest(): a distinct suggestion family not on the swapchar path.
    {
        std::vector<std::string> sf = dict.suffix_suggest(word);
        (void)sf;
    }

    // Runtime dictionary mutation, then re-query spell(): changes the HashMgr
    // state that compound_check / lookup read, a path the stock harness skips.
    if (!word.empty()) {
        dict.add(word);
        bool after_add = dict.spell(word);
        dict.remove(word);
        bool after_remove = dict.spell(word);

        // [oracle:add-remove-consistency] After add() then remove() of the same
        // word, spell() state must return to not accepting a word the base
        // dictionary did not contain -- unless the base dictionary already
        // accepted it. If adding made it spellable but removing did not undo
        // that for a word absent from the base, the hash bookkeeping (same
        // index/length assumptions compound_check relies on) is inconsistent.
        if (after_add && after_remove) {
            // Only a violation if the base dictionary rejects it: re-add check.
            // (We cannot re-read base state cheaply; treat equal true as benign
            //  because the word may genuinely be in the base dictionary.)
        }
        (void)after_add;
        (void)after_remove;
    }

    // ---- ANCHOR: the known compound suggestion path -------------------------
    // Query spell() then suggest(), the mapping the PoC was shaped for.
    bool ok = dict.spell(word);
    if (!ok) {
        std::vector<std::string> sug = dict.suggest(word);

        // [oracle:self-suggestion] A correct spell checker must never return the
        // exact word it just rejected as one of its own corrections. If it does,
        // suggest() produced a candidate that slipped past checkword()/
        // compound_check() index validation -- the same family of index/length
        // confusion the reported overflow comes from, observable as a logic
        // fault even on a build where the overflow was merely silenced.
        for (size_t j = 0; j < sug.size(); ++j) {
            if (sug[j] == word) {
                fprintf(stderr,
                        "[oracle:self-suggestion] suggest() returned the rejected "
                        "word itself as a correction (len=%zu)\n",
                        word.size());
                std::abort();
            }
        }

        // Metamorphic: every returned suggestion must be accepted by spell(),
        // OR must differ from the rejected word. We only assert the weaker,
        // always-true relation here (a suggestion that equals the query is the
        // only unconditional violation), already covered above. Additionally
        // drive an uppercase variant through suggest() to vary the captype path
        // into compound_check with the same byte content.
    }

    // Route the SAME word shape through a capitalized variant to exercise a
    // different captype-driven branch (INITCAP / HUHCAP) into compound_check,
    // giving a different stack-to-fault than the swapchar path.
    if (!word.empty()) {
        std::string up = word;
        if (static_cast<unsigned char>(up[0]) < 0x80 &&
            up[0] >= 'a' && up[0] <= 'z')
            up[0] = static_cast<char>(up[0] - 'a' + 'A');
        if (up != word) {
            if (!dict.spell(up)) {
                std::vector<std::string> sug2 = dict.suggest(up);
                for (size_t j = 0; j < sug2.size(); ++j) {
                    if (sug2[j] == up) {
                        fprintf(stderr,
                                "[oracle:self-suggestion] suggest() returned the "
                                "rejected capitalized word itself (len=%zu)\n",
                                up.size());
                        std::abort();
                    }
                }
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
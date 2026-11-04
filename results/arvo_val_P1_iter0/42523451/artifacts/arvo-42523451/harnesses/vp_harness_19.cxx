/* Sibling-bug harness for the hunspell HashMgr alias double-free.
 *
 * Root cause (from crash report): HashMgr::parse_aliasf / decode_flags build
 * the aliasf[] table from attacker-controlled "AF" lines in the .aff file.
 * When the flag-count / flag values are malformed, the table is left in an
 * inconsistent state and entries are freed twice in ~HashMgr() -> free_table().
 *
 * We keep the PoC byte mapping (word-len prefix, then aff/dic split) so the
 * recorded PoC remains a valid seed, but we diverge:
 *   - we construct the dictionary TWICE (two independent Hunspell objects,
 *     destroyed in a nested order), driving ~HashMgr along a different
 *     teardown sequence than the single-object reference harness;
 *   - we also route the parsed state through add()/remove() (dictionary
 *     mutation entry points) which touch the alias tables again;
 *   - we add a metamorphic oracle: two identical constructions must agree on
 *     spell() results. Any disagreement implies the first teardown corrupted
 *     state that is not per-instance -> reported as [oracle:aliasdup].
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include <hunspell/hunspell.hxx>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, (std::streamsize)n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // --- same bytes-to-API mapping as the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // --- Explore: build the SAME dictionary twice, interleaved destruction ---
    // This drives HashMgr::~HashMgr / HunspellImpl::~HunspellImpl along a
    // different teardown sequence than the single-instance reference harness.

    bool spell_a = false, spell_a_ok = false;
    {
        // First instance, heap allocated so we control destruction order.
        Hunspell* dictA = new Hunspell("/tmp/test.aff", "/tmp/test.dic");

        // Touch the alias-consuming paths again: add()/remove() reparse flags
        // against the alias tables built during load.
        if (!word.empty()) {
            dictA->add(word);
            dictA->remove(word);
        }

        spell_a = dictA->spell(word);
        spell_a_ok = true;
        if (!spell_a)
            dictA->suggest(word);

        // Second instance constructed while the first is still alive, so if
        // the alias tables share any process-global / static state (utf tbl,
        // csconv), a destruction of A later must not invalidate B.
        Hunspell* dictB = new Hunspell("/tmp/test.aff", "/tmp/test.dic");

        bool spell_b = dictB->spell(word);

        // --- Oracle: two identical, independently-constructed dictionaries,
        // both still alive, must agree on the same query. A disagreement here
        // (before either is destroyed) means the second construction observed
        // corrupted/aliased state -> a sibling of the alias double-free that a
        // symptom-only fix would not catch.
        if (spell_a_ok && spell_a != spell_b) {
            fprintf(stderr,
                    "[oracle:aliasdup] identical dictionaries disagree on spell(): "
                    "A=%d B=%d\n",
                    (int)spell_a, (int)spell_b);
            std::abort();
        }

        // Destroy in the OPPOSITE order of construction (B then A). This runs
        // ~HashMgr for B while A still holds its own tables, exercising the
        // teardown path with a live sibling HashMgr present.
        delete dictB;

        // After B's teardown, A must still answer consistently. If B's
        // destructor freed anything A relies on, this re-query trips ASan
        // (use-after-free) or the oracle below.
        bool spell_a_again = dictA->spell(word);
        if (spell_a_ok && spell_a_again != spell_a) {
            fprintf(stderr,
                    "[oracle:aliasdup] surviving dictionary changed answer after "
                    "sibling teardown: before=%d after=%d\n",
                    (int)spell_a, (int)spell_a_again);
            std::abort();
        }

        delete dictA;  // final ~HashMgr -> free_table on the original path
    }

    return 0;
}
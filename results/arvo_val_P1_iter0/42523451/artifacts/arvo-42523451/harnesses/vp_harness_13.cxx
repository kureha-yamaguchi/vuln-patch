/* Sibling-bug harness for hunspell HashMgr alias-flag parsing / destructor
 * double-free root cause (hashmgr.cxx parse_aliasf -> decode_flags).
 *
 * Instead of re-finding the destructor double-free, this harness keeps the
 * PoC byte mapping (word + aff + dic split) but drives the SAME parsed state
 * through a distinct call sequence: construct, exercise, DESTROY, then
 * reconstruct from the identical files and exercise again. It then applies a
 * metamorphic oracle: a correct parser is deterministic, so two independent
 * Hunspell objects built from byte-identical aff/dic files must agree on the
 * spell() verdict of the same word and must expose the same stem/analysis.
 * A corrupted alias table (negative / overflowing AF indices) makes the two
 * builds disagree, firing the oracle where no sanitizer would.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, static_cast<std::streamsize>(n));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    // Keep the reference harness byte-to-API mapping exactly so the recorded
    // PoC stays a valid seed.
    const char* data = reinterpret_cast<const char*>(data_);
    if (size < 1)
        return 0;

    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    // Use distinct file paths so parallel runs are less likely to collide and
    // so the two reconstructions below read byte-identical source files.
    const char* aff_path = "/tmp/sib_test.aff";
    const char* dic_path = "/tmp/sib_test.dic";

    write_file(aff_path, affbuf, affsize);
    write_file(dic_path, dicbuf, dicsize);

    // ---- First build: exercise, capture verdicts, then destroy. ----
    bool spell1 = false;
    std::vector<std::string> stems1;
    std::vector<std::string> analysis1;
    {
        Hunspell dict(aff_path, dic_path);
        spell1 = dict.spell(word);
        if (!spell1) {
            // Touch suggest to walk the AffixMgr/HashMgr path the original
            // harness uses; discard results.
            std::vector<std::string> sugg = dict.suggest(word);
            (void)sugg;
        }
        stems1 = dict.stem(word);
        analysis1 = dict.analyze(word);
        // dict destructor runs here -> HashMgr::~HashMgr() along the target
        // call graph (Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl ->
        // delete HashMgr). This is the uncovered destructor route.
    }

    // ---- Second build from the SAME files: must reproduce verdicts. ----
    bool spell2 = false;
    std::vector<std::string> stems2;
    std::vector<std::string> analysis2;
    {
        Hunspell dict2(aff_path, dic_path);
        spell2 = dict2.spell(word);
        if (!spell2) {
            std::vector<std::string> sugg = dict2.suggest(word);
            (void)sugg;
        }
        stems2 = dict2.stem(word);
        analysis2 = dict2.analyze(word);
    }

    // Oracle: deterministic construction. Two Hunspell objects built from
    // byte-identical aff/dic files must give identical results for the same
    // word. A corrupted alias-flag table (the root cause here) can store
    // garbage flag pointers / counts whose interpretation differs between
    // runs or whose stems/analyses are nondeterministic.
    if (spell1 != spell2) {
        fprintf(stderr,
                "[oracle:alias-nondeterministic-spell] spell() disagreed across "
                "identical reloads: %d vs %d\n",
                (int)spell1, (int)spell2);
        std::abort();
    }

    if (stems1.size() != stems2.size()) {
        fprintf(stderr,
                "[oracle:alias-nondeterministic-stemcount] stem() count "
                "disagreed across identical reloads: %zu vs %zu\n",
                stems1.size(), stems2.size());
        std::abort();
    }
    for (size_t i = 0; i < stems1.size(); ++i) {
        if (stems1[i] != stems2[i]) {
            fprintf(stderr,
                    "[oracle:alias-nondeterministic-stem] stem[%zu] disagreed "
                    "across identical reloads\n",
                    i);
            std::abort();
        }
    }

    if (analysis1.size() != analysis2.size()) {
        fprintf(stderr,
                "[oracle:alias-nondeterministic-analysiscount] analyze() count "
                "disagreed across identical reloads: %zu vs %zu\n",
                analysis1.size(), analysis2.size());
        std::abort();
    }
    for (size_t i = 0; i < analysis1.size(); ++i) {
        if (analysis1[i] != analysis2[i]) {
            fprintf(stderr,
                    "[oracle:alias-nondeterministic-analysis] analyze[%zu] "
                    "disagreed across identical reloads\n",
                    i);
            std::abort();
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
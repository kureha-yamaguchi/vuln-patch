#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Write a buffer to a path.
static void write_file(const char* path, const char* data, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(data, static_cast<std::streamsize>(len));
    f.close();
}

// Carve the input the SAME way the reference harness does:
//   [0]        = wordlen
//   [1..wordlen] = word
//   rest split in half -> aff, dic
// This keeps the recorded PoC a valid seed. We then diverge by driving the
// SAME parsed state through a different lifecycle / call order so the stack
// into ~HashMgr differs from the reference target, and by adding a tagged
// oracle that checks parse-state stability across independent constructions.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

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

    const char* affdata = data;
    const char* dicdata = data + affsize;

    write_file("/tmp/test2.aff", affdata, affsize);
    write_file("/tmp/test2.dic", dicdata, dicsize);

    const char* AFF = "/tmp/test2.aff";
    const char* DIC = "/tmp/test2.dic";

    // --- Entry path A -----------------------------------------------------
    // Construct, exercise an analysis mode the reference harness does NOT use
    // (stem/analyze/morphological), then destroy. This drives the alias flag
    // tables (aliasf / aliasm, populated by parse_aliasf / parse_aliasm,
    // decoded via decode_flags) through additional read paths before the
    // destructor runs -- a different route into the same free_table()/
    // ~HashMgr() region than spell()/suggest().
    {
        Hunspell dict(AFF, DIC);

        // Touch morphological/stem machinery, which consumes the alias
        // tables differently than plain spell().
        std::vector<std::string> stems = dict.stem(word);
        (void)stems;
        std::vector<std::string> analysis = dict.analyze(word);
        (void)analysis;

        // Also run generation, which re-reads flag/alias structures.
        std::vector<std::string> gens = dict.generate(word, word);
        (void)gens;

        // Oracle: calling stem() twice on the same input must be
        // deterministic for any correct implementation. A corrupted alias
        // table (the root cause) can make the second call observe mutated
        // state. This fires where no sanitizer does.
        std::vector<std::string> stems2 = dict.stem(word);
        if (stems.size() != stems2.size()) {
            fprintf(stderr,
                    "[oracle:stem-nondeterminism] stem() result size changed "
                    "across identical calls: %zu vs %zu\n",
                    stems.size(), stems2.size());
            std::abort();
        }
        for (size_t i = 0; i < stems.size(); ++i) {
            if (stems[i] != stems2[i]) {
                fprintf(stderr,
                        "[oracle:stem-nondeterminism] stem() element %zu "
                        "differs across identical calls\n", i);
                std::abort();
            }
        }
        // dict destroyed here -> ~Hunspell -> ~HunspellImpl -> ~HashMgr.
    }

    // --- Entry path B -----------------------------------------------------
    // A SECOND, independent construction+destruction from the exact same
    // files. The alias parsing (parse_aliasf / decode_flags) must produce an
    // equivalent, self-consistent HashMgr every time; if the first teardown
    // corrupted process-global state (free_utf_tbl / shared tables) the second
    // construction's teardown will trip the same double-free from a distinct
    // stack. Reaching ~HashMgr a second time independently is the sibling path.
    {
        Hunspell dict2(AFF, DIC);

        // Exercise suggest + spell to populate caches, then destroy. Different
        // call order than path A so the state reaching ~HashMgr differs.
        bool ok = dict2.spell(word);
        if (!ok) {
            std::vector<std::string> sug = dict2.suggest(word);
            (void)sug;
        }

        // Oracle: spell() must be idempotent across repeated calls on the same
        // word with unchanged dictionary state.
        bool ok2 = dict2.spell(word);
        if (ok != ok2) {
            fprintf(stderr,
                    "[oracle:spell-nondeterminism] spell() verdict changed "
                    "across identical calls: %d vs %d\n", (int)ok, (int)ok2);
            std::abort();
        }
        // dict2 destroyed here.
    }

    return 0;
}
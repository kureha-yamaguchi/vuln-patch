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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size)
{
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // --- same bytes-to-API mapping as the reference harness ---
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    // Write aff/dic exactly as the reference harness does so the PoC stays valid.
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    // Construct the main dictionary (parses AF aliases through the vulnerable path).
    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: query the encoding (get_dic_encoding) before deeper work.
    const char* enc = dict.get_dic_encoding();
    (void)enc;

    // NEW ROUTE: load the SAME dictionary a SECOND time via add_dic.
    // This constructs an additional HashMgr that re-parses the AF table and
    // runs load_tables again, pushing another entry into m_HMgrs. Each extra
    // HashMgr is destroyed in the ~HunspellImpl loop, so a sentinel-bearing
    // shared alias vector double-frees in that second instance -- the H7/H4
    // ownership assumption in free_table over a distinct HashMgr object.
    dict.add_dic("/tmp/test.dic");

    // Drive the fuzzed input through the query APIs across BOTH dictionaries'
    // merged state so the shared alias pointers get referenced.
    bool ok = dict.spell(word);

    std::vector<std::string> sug;
    if (!ok)
        sug = dict.suggest(word);

    // --- Metamorphic oracle (option #3): idempotence of spell() ---
    // A correct spell checker must be deterministic: spell(word) called twice
    // on an unmodified dictionary must return the same verdict. A broken
    // ownership/alias state (freed-then-reused flag vectors) can flip this
    // without tripping ASan. Only assert on inputs the library accepted.
    bool ok2 = dict.spell(word);
    if (ok != ok2) {
        fprintf(stderr,
                "[oracle:spell-nondeterministic] spell(word) returned %d then %d "
                "for identical state\n", (int)ok, (int)ok2);
        std::abort();
    }

    // --- Metamorphic oracle: a word deemed correct must not be its own
    // misspelling suggestion. A suggestion list that echoes a word the
    // checker just certified correct indicates corrupted flag/alias state. ---
    if (ok) {
        std::vector<std::string> self = dict.suggest(word);
        for (size_t i = 0; i < self.size(); ++i) {
            if (self[i] == word) {
                fprintf(stderr,
                        "[oracle:suggest-echoes-correct] correct word reappears "
                        "as a suggestion for itself\n");
                std::abort();
            }
        }
    }

    // Exercise analyze/stem across the merged state too (real work on the
    // shared alias vectors before teardown triggers the destructor path).
    std::vector<std::string> an = dict.analyze(word);
    std::vector<std::string> st = dict.stem(word);
    (void)an;
    (void)st;

    // Destroying 'dict' here runs ~HunspellImpl, which deletes every entry in
    // m_HMgrs -- including the second HashMgr added via add_dic -- exercising
    // the free_table alias-sharing ownership assumption on a distinct object.
    return 0;
}
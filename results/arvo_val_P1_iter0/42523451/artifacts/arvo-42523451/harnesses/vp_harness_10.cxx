#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

#include <hunspell/hunspell.hxx>

// Keep the reference harness's bytes-to-API mapping exactly, so the recorded
// PoC remains a valid seed: first byte = word length, then the word, then the
// remainder split into aff / dic halves. We DIVERGE by driving the input into
// the HashMgr / HunspellImpl / Hunspell destructor region directly via object
// construction+teardown (no spell()/suggest() on the main path), and by adding
// a metamorphic idempotence oracle over repeated construction.

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, (std::streamsize)n);
    f.close();
}

// Probe the dictionary in a way that forces the alias/flag machinery to be
// walked (encode_flag / stem lookups exercise aliasf/aliasm tables) without
// going through the spell()/suggest() path already covered.
static size_t probe_state(Hunspell& dict, const std::string& word) {
    size_t acc = 0;

    // analyze() walks the hash/alias structures differently from spell().
    std::vector<std::string> an = dict.analyze(word);
    acc += an.size();
    for (size_t i = 0; i < an.size(); ++i)
        acc += an[i].size();

    // stem() likewise touches the alias-flag tables.
    std::vector<std::string> st = dict.stem(word);
    acc += st.size() * 131u;
    for (size_t i = 0; i < st.size(); ++i)
        acc += st[i].size();

    // morphological generation exercises aliasm.
    std::vector<std::string> sg = dict.suffix_suggest(word);
    acc += sg.size() * 977u;

    return acc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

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

    // --- Pass 1: construct, probe via analyze/stem (NOT spell/suggest),
    //             then let the destructor run (this drives ~HashMgr via a
    //             different stack than the covered spell/suggest path). ---
    size_t sig1 = 0;
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        sig1 = probe_state(dict, word);
        // destructor runs here -> HunspellImpl::~HunspellImpl -> HashMgr::~HashMgr
    }

    // --- Pass 2: reconstruct the SAME files into a SECOND Hunspell object.
    //     Parsing the identical aff/dic must yield an identical observable
    //     signature. If the alias-flag parser (parse_aliasf / decode_flags)
    //     left state that depends on prior freed/reused memory, the two passes
    //     disagree -- a sibling of the double-free root cause, detectable even
    //     if a fix merely suppressed the ASan symptom. ---
    size_t sig2 = 0;
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        sig2 = probe_state(dict, word);
    }

    if (sig1 != sig2) {
        fprintf(stderr,
                "[oracle:aliasf-parse-nondeterminism] "
                "identical aff/dic produced divergent results across two "
                "constructions: sig1=%zu sig2=%zu\n",
                sig1, sig2);
        std::abort();
    }

    // --- Pass 3: nested lifetimes. Construct a second object while the first
    //     is still alive, then destroy in reverse order. If parse_aliasf built
    //     aliased pointers shared across HashMgr instances (the suspected root
    //     cause: an alias entry pointing into memory freed/owned elsewhere),
    //     the interleaved teardown surfaces it along yet another stack. ---
    {
        Hunspell* a = new Hunspell("/tmp/test.aff", "/tmp/test.dic");
        Hunspell* b = new Hunspell("/tmp/test.aff", "/tmp/test.dic");
        size_t sa = probe_state(*a, word);
        size_t sb = probe_state(*b, word);
        if (sa != sb) {
            fprintf(stderr,
                    "[oracle:aliasf-cross-instance] "
                    "two concurrently-live Hunspell instances over identical "
                    "files disagree: sa=%zu sb=%zu\n",
                    sa, sb);
            delete a;
            delete b;
            std::abort();
        }
        // Reverse-order destruction: b's ~HashMgr then a's ~HashMgr.
        delete b;
        delete a;
    }

    return 0;
}
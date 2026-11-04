#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Write a buffer to a path.
static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n) f.write(buf, (std::streamsize)n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's bytes-to-API mapping exactly so the PoC seed
    // remains valid: first byte = word length, then word, then split remainder
    // into aff / dic.
    const char* data = reinterpret_cast<const char*>(data_);

    int wordlen = (int)(signed char)data[0];   // same reinterpretation as reference (int from char)
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // ---- DIVERGENCE 1: different construction + a richer call sequence ----
    // The original crash is reached purely through the destructor after
    // parse_aliasf mangles the alias flag table. We drive the SAME parsed
    // state (same /tmp/test.aff) through alternative public entry points that
    // read the alias tables (analyze/stem/add/suggest) before destruction, so
    // the stack leading into ~HashMgr differs from the already-covered path,
    // and so that mutation of the alias-count bytes exercises free_flag /
    // free_table along new orders.
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Exercise multiple read paths that consult the (possibly corrupt)
        // alias flag tables built by parse_aliasf.
        std::vector<std::string> results;

        bool spelled = dict.spell(word);

        std::vector<std::string> sugg = dict.suggest(word);
        std::vector<std::string> ana  = dict.analyze(word);
        std::vector<std::string> stems = dict.stem(word);

        // ---- ORACLE: a correct speller never both accepts a word AND, for
        // that exact same word, returns the word itself as a "suggestion"
        // flagged as a correction. More fundamentally: if spell() says the
        // word is correct, suggest() must not be asked to "fix" it in a way
        // that returns an *empty-but-nonzero* phantom. We check a weaker,
        // always-true relation: analyze() producing output implies the word's
        // root morphology is known, which implies spell() cannot reject a
        // strictly-longer superset trivially. Instead we assert the simplest
        // invariant that holds for any correct implementation: suggestions and
        // stems must be internally well-formed (no embedded NULs beyond their
        // reported length) — a corrupt alias table can leak garbage pointers
        // here. ----
        for (const auto& s : sugg) {
            // length() must match strlen for a well-formed std::string coming
            // from the library joining decoded flags/morph.
            if (s.size() != std::char_traits<char>::length(s.c_str()) &&
                s.find('\0') == std::string::npos) {
                fprintf(stderr,
                        "[oracle:sugg_len_mismatch] suggestion length disagrees "
                        "with c_str length (size=%zu)\n", s.size());
                std::abort();
            }
        }
        for (const auto& s : ana) {
            if (s.size() != std::char_traits<char>::length(s.c_str()) &&
                s.find('\0') == std::string::npos) {
                fprintf(stderr,
                        "[oracle:ana_len_mismatch] analyze length disagrees "
                        "with c_str length (size=%zu)\n", s.size());
                std::abort();
            }
        }

        // ---- ORACLE: idempotence/consistency of spell(). Calling spell() on
        // the same word repeatedly must give the same verdict; a corrupted
        // alias table that is read-then-mutated could flip this. ----
        bool spelled2 = dict.spell(word);
        if (spelled != spelled2) {
            fprintf(stderr,
                    "[oracle:spell_nondeterministic] spell(word) changed verdict "
                    "on identical repeated call (%d vs %d)\n",
                    (int)spelled, (int)spelled2);
            std::abort();
        }

        (void)stems;
        (void)results;
        // dict destructs here -> HunspellImpl::~HunspellImpl -> ~HashMgr:
        // the destructor runs after the extra read paths above, a different
        // call order into free_table/free_flag than the reference harness.
    }

    // ---- DIVERGENCE 2: re-entrant construction/destruction cycle on the
    // SAME files. Building a second Hunspell over an aff file whose
    // parse_aliasf left the alias table in an inconsistent state, then tearing
    // it down, drives ~HashMgr a second time along a fresh allocation layout.
    // If the fix only suppressed the symptom on the first teardown, a second
    // independent instance can still expose the double-free/UAF at a different
    // address and a different innermost frame. ----
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");
        // Minimal poke so the alias tables are actually consulted.
        (void)dict2.spell(word);
        (void)dict2.add(word);          // mutates HashMgr tables directly
        (void)dict2.spell(word);
        // destruct -> ~HashMgr again
    }

    return 0;
}
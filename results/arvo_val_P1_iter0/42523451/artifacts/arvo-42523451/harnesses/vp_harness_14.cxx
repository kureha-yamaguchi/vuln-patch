#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <vector>
#include <hunspell/hunspell.hxx>

// Write a buffer to a path.
static void dump(const char* path, const char* p, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n) f.write(p, (std::streamsize)n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    // Keep the reference harness's bytes-to-API mapping so the recorded PoC
    // remains a valid seed: first byte = word length, then word, then the
    // remainder split in half into .aff and .dic.
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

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

    // Two independent file pairs so each Hunspell owns distinct temp files.
    dump("/tmp/sib.aff", data, affsize);
    dump("/tmp/sib.dic", data + affsize, dicsize);
    dump("/tmp/sib2.aff", data, affsize);
    dump("/tmp/sib2.dic", data + affsize, dicsize);

    // --- Entry path / call sequence distinct from the reference harness. ---
    //
    // The reference harness builds ONE dict and calls spell()/suggest().
    // Here we build the dictionary, then exercise a wider slice of the public
    // API (add_dic / add / remove / analyze / stem) which forces repeated
    // parsing-dependent state through the HashMgr, then let BOTH objects
    // destruct. The alias-table corruption from parse_aliasf/decode_flags
    // (the root cause) surfaces at HashMgr::~HashMgr along these paths too.

    // Probe word: derive a second, library-independent probe from the fuzzed
    // word so we also test a different flag/affix lookup route.
    std::string probe = word.empty() ? std::string("a") : word;

    int verdictA = -1, verdictB = -1;

    {
        Hunspell dictA("/tmp/sib.aff", "/tmp/sib.dic");

        // Drive extra entry points that re-touch HashMgr-managed state.
        verdictA = dictA.spell(probe) ? 1 : 0;

        std::vector<std::string> sug  = dictA.suggest(probe);
        std::vector<std::string> ana  = dictA.analyze(probe);
        std::vector<std::string> stm  = dictA.stem(probe);
        (void)sug; (void)ana; (void)stm;

        // Mutating entry points: add then remove a word. These touch the
        // hash table (the structure freed in free_table()) directly, giving
        // a different route into the destructor's cleanup than spell() alone.
        dictA.add(probe);
        (void)dictA.spell(probe);
        dictA.remove(probe);

        // Load a secondary dictionary into the SAME object: this appends an
        // extra HashMgr to m_HMgrs, so HunspellImpl::~HunspellImpl must free
        // more than one HashMgr -- a destructor path the reference harness
        // never reaches.
        dictA.add_dic("/tmp/sib2.dic");
        verdictA = dictA.spell(probe) ? 1 : 0;

        // dictA destructs here: ~Hunspell -> ~HunspellImpl -> N * ~HashMgr.
    }

    {
        // Second, independent construction from identical bytes. A correct
        // parser is deterministic: identical .aff/.dic must yield the same
        // spell() verdict for the same probe word. If the alias/flag table
        // corruption makes the verdict depend on heap residue or on an
        // out-of-range alias index, the two runs can disagree even though
        // neither (yet) trips the sanitizer -- a sibling of the double-free
        // that lives in the same parse_aliasf/decode_flags root cause.
        Hunspell dictB("/tmp/sib2.aff", "/tmp/sib2.dic");
        verdictB = dictB.spell(probe) ? 1 : 0;
        // dictB destructs here.
    }

    // Metamorphic oracle: determinism of spell() across identical inputs,
    // measured BEFORE the second object loaded an extra dictionary. We only
    // compare the pristine first verdict path, so re-measure cleanly:
    {
        Hunspell dictC("/tmp/sib.aff", "/tmp/sib.dic");
        int verdictC = dictC.spell(probe) ? 1 : 0;

        if (verdictB != -1 && verdictC != -1 && verdictB != verdictC) {
            fprintf(stderr,
                "[oracle:spell-determinism] identical dictionaries disagree on "
                "spell(\"%s\"): %d vs %d\n",
                probe.c_str(), verdictB, verdictC);
            std::abort();
        }
    }

    (void)verdictA;
    return 0;
}
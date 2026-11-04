#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Build a .aff that enables the compound cycle (cpdsuggest==1) with a
// CHECKCOMPOUNDPATTERN entry (the branch that adjusts cmax = len - cpdmin + 1
// and advances `i` past the real buffer inside AffixMgr::compound_check), plus
// small CPDMIN so the compound suggestion cycle runs and twowords splits.
// The fuzzer may still mutate the dic/word payload, but the aff scaffold keeps
// us inside the right dialect from input #1.
static void write_aff(const char* path, const uint8_t* extra, size_t extralen) {
    std::ofstream aff(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff << "SET UTF-8\n";
    aff << "TRY esianrtolcdugmphbyfvkwzESIANRTOLCDUGMPHBYFVKWZ'\n";
    aff << "COMPOUNDMIN 1\n";
    aff << "COMPOUNDFLAG A\n";
    aff << "COMPOUNDBEGIN B\n";
    aff << "COMPOUNDMIDDLE C\n";
    aff << "COMPOUNDEND D\n";
    aff << "COMPOUNDPERMITFLAG P\n";
    aff << "COMPOUNDFORBIDFLAG F\n";
    aff << "ONLYINCOMPOUND O\n";
    aff << "CHECKCOMPOUNDPATTERN 2\n";
    aff << "CHECKCOMPOUNDPATTERN a b\n";
    aff << "CHECKCOMPOUNDPATTERN x y z\n";
    aff << "CHECKCOMPOUNDREP\n";
    aff << "CHECKCOMPOUNDTRIPLE\n";
    aff << "SIMPLIFIEDTRIPLE\n";
    aff << "MAXCPDSUGS 100\n";
    aff << "REP 1\n";
    aff << "REP a ab\n";
    // Splice fuzz bytes as an extra (possibly malformed) tail; the parser must
    // tolerate it, and mutation of these bytes explores aff parsing too.
    if (extra && extralen) {
        aff << "# ";
        aff.write(reinterpret_cast<const char*>(extra),
                  static_cast<std::streamsize>(extralen));
        aff << "\n";
    }
    aff.close();
}

static void write_dic(const char* path, const uint8_t* extra, size_t extralen) {
    std::ofstream dic(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic << "6\n";
    dic << "a/ABCDP\n";
    dic << "b/ABCDP\n";
    dic << "ab/ABCDP\n";
    dic << "x/ABCDP\n";
    dic << "y/ABCDP\n";
    dic << "z/ABCDP\n";
    if (extra && extralen) {
        // append fuzz-derived dic lines (mutation explores dic parsing)
        dic.write(reinterpret_cast<const char*>(extra),
                  static_cast<std::streamsize>(extralen));
        dic << "\n";
    }
    dic.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // --- Keep the reference harness's byte-to-API mapping for the main word ---
    // first byte = word length, then that many bytes are the word to feed in.
    int wordlen = static_cast<int>(static_cast<signed char>(data[0]));
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || static_cast<size_t>(wordlen) > rem)
        return 0;

    std::string word(reinterpret_cast<const char*>(p), static_cast<size_t>(wordlen));
    p += wordlen;
    rem -= wordlen;

    // Split the remainder into aff-extra and dic-extra payloads, same spirit as
    // the reference harness (rest split in two), but we build our own compound
    // dialect scaffold around them so we start inside the compound cycle.
    size_t affextra = rem / 2;
    size_t dicextra = rem - affextra;
    const uint8_t* affp = p;
    const uint8_t* dicp = p + affextra;

    try {
        write_aff("/tmp/cpdtwo.aff", affp, affextra);
        write_dic("/tmp/cpdtwo.dic", dicp, dicextra);
    } catch (...) {
        return 0;
    }

    static Hunspell* dict = nullptr;
    // Fresh dictionary per input: the .aff/.dic content is fuzz-derived.
    // (Hunspell owns its internals; we just delete the object we created.)
    try {
        if (dict) {
            delete dict;
            dict = nullptr;
        }
        dict = new Hunspell("/tmp/cpdtwo.aff", "/tmp/cpdtwo.dic");
    } catch (...) {
        dict = nullptr;
        return 0;
    }
    if (!dict)
        return 0;

    // NEW ROUTE: use add() (a public entry point not driving the accepted
    // crash path) to register short word fragments at runtime. This makes the
    // twowords per-half split land on words that exist in the dictionary, so
    // the cpdsuggest==1 compound cycle -> twowords -> checkword(cpdsuggest=1)
    // -> compound_check actually runs on the short fragments, exercising the
    // unchecked st[i]/word.compare(i,...) index on word fragments rather than
    // on a full swapchar candidate.
    try {
        dict->add("ab");
        dict->add("xy");
        dict->add("yz");
        dict->add("xyz");
        // also inject fragments derived from the fuzzed word so mutation can
        // make twowords splits match
        if (!word.empty()) {
            size_t half = word.size() / 2;
            if (half >= 1) {
                std::string h1 = word.substr(0, half);
                std::string h2 = word.substr(half);
                dict->add(h1);
                dict->add(h2);
            }
        }
    } catch (...) {
        // add may throw on malformed content; keep going if it didn't crash
    }

    // Now drive the fuzzed word through the suggestion machinery. With the
    // compound dialect enabled and short dictionary fragments present, the
    // cpdsuggest==1 cycle in SuggestMgr::suggest runs twowords(), splitting the
    // candidate at every position and routing each half through
    // checkword(cpdsuggest=1) -> compound_check.
    try {
        if (!dict->spell(word)) {
            std::vector<std::string> sug = dict->suggest(word);
            (void)sug;
        }
    } catch (...) {
        return 0;
    }

    // Also try a couple of related words (uppercase / shorter variants) to
    // push the twowords splits toward the cmax length boundary without the
    // generic swapchar path dominating.
    try {
        if (word.size() >= 2) {
            std::string shorter = word.substr(0, word.size() - 1);
            if (!dict->spell(shorter))
                (void)dict->suggest(shorter);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
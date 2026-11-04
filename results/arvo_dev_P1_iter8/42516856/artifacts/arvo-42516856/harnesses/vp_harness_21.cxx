/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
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

// H2: SuggestMgr::swapchar_utf
//
// Route: Hunspell::suggest(word) with a UTF-8 dictionary
//        -> SuggestMgr::suggest (utf8 branch)
//        -> swapchar_utf -> testsug -> checkword -> compound_check
//
// We build the .aff/.dic container ourselves so the fuzzer starts INSIDE the
// UTF-8 compound dialect (SET UTF-8 + COMPOUNDFLAG + CHECKCOMPOUNDPATTERN +
// small CPDMIN). The fuzz bytes become the dictionary word list and the
// suggest() query word, so the fuzzer owns the candidate lengths/contents that
// drive cmin/cmax and the st[i] index past the heap allocation.

static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path,
                    std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve a word length from the first byte (give libFuzzer the full range,
    // no clamping to "safe" values).
    size_t wordlen = static_cast<size_t>(data[0]);
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen > rem)
        wordlen = rem;

    // The query word fed into suggest(): the fuzzer owns these bytes, forming a
    // (possibly valid-ish) UTF-8 word that becomes the swap-mutated candidate.
    std::string word(reinterpret_cast<const char*>(p), wordlen);
    p += wordlen;
    rem -= wordlen;

    // The remaining bytes become the dictionary word entries. We splice them
    // into a .dic so the loaded hash table contains fuzzer-controlled stems
    // flagged for compounding.
    std::string dic_words(reinterpret_cast<const char*>(p), rem);

    // Build a UTF-8 compound .aff with the branches that drive compound_check's
    // checkcompoundpattern cmax = len - cpdmin + 1 adjustment.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "TRY aioertnsclmdpghubyfvwz\n";
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDBEGIN B\n";
    aff += "COMPOUNDMIDDLE M\n";
    aff += "COMPOUNDEND E\n";
    aff += "COMPOUNDMIN 1\n";
    aff += "CHECKCOMPOUNDPATTERN 2\n";
    aff += "CHECKCOMPOUNDPATTERN a b x y\n";
    aff += "CHECKCOMPOUNDPATTERN 0 0\n";
    aff += "CHECKCOMPOUNDREP\n";
    aff += "MAXCPDSUGS 100\n";

    // Build a .dic. First line is an (approximate) count, then entries. Each
    // fuzzer-supplied line is tagged with the compound flags so the compound
    // path is enabled for these stems. We also inject a few short stems so the
    // candidate words degenerate to lengths that push the index to the edge.
    std::string dic;
    {
        std::ostringstream os;
        // Split dic_words into lines and flag each.
        std::vector<std::string> entries;
        std::string cur;
        for (size_t i = 0; i < dic_words.size(); ++i) {
            char c = dic_words[i];
            if (c == '\n') {
                if (!cur.empty())
                    entries.push_back(cur);
                cur.clear();
            } else if (c != '\0') {
                cur.push_back(c);
            }
        }
        if (!cur.empty())
            entries.push_back(cur);

        // Seed a couple of short compounding stems to exercise the boundary.
        entries.push_back("a");
        entries.push_back("b");
        entries.push_back("ab");

        os << (entries.size()) << "\n";
        for (size_t i = 0; i < entries.size(); ++i) {
            // Strip any embedded slash so we control the affix flags.
            std::string e = entries[i];
            std::string clean;
            for (size_t j = 0; j < e.size(); ++j) {
                if (e[j] != '/')
                    clean.push_back(e[j]);
            }
            if (clean.empty())
                continue;
            os << clean << "/ABME\n";
        }
        dic = os.str();
    }

    write_file("/tmp/test_h2.aff", aff);
    write_file("/tmp/test_h2.dic", dic);

    try {
        Hunspell dict("/tmp/test_h2.aff", "/tmp/test_h2.dic");

        // Drive the UTF-8 suggest path: if the word is not spelled, suggest()
        // runs the swapchar_utf mutator and feeds candidates into
        // checkword -> compound_check.
        if (!dict.spell(word)) {
            std::vector<std::string> sug = dict.suggest(word);
            (void)sug;
        }

        // Re-entrant use: run suggest directly on a trimmed variant to exercise
        // short/degenerate candidate lengths through the same utf8 mutators.
        if (word.size() >= 2) {
            std::string shorter = word.substr(0, word.size() - 1);
            std::vector<std::string> sug2 = dict.suggest(shorter);
            (void)sug2;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
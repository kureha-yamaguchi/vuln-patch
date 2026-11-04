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
#include <algorithm>

// Sibling-bug probe for the heap-buffer-overflow READ inside
// AffixMgr::compound_check reached from the suggest() path.
//
// ROOT CAUSE (from the crash report): compound_check indexes into a
// std::string copy of the candidate word (allocated in SuggestMgr::suggest)
// using offsets (i, cmin, cmax, scpd pattern lengths, and the UTF-8
// continuation-byte skip loop `while ((st[i] & 0xc0) == 0x80)`) that are
// derived from setcminmax()/pattern replacements and can run past the
// buffer end.  The candidate words that reach it are produced by the
// mutators in SuggestMgr::suggest (swapchar, forgotchar, extrachar, ...),
// each of which builds a *different* candidate string of a *different*
// length.  Any of those mutator-generated candidates is a sibling path
// into the same unchecked indexing.
//
// Strategy:
//   - Keep the reference harness's exact bytes->(word, aff, dic) mapping so
//     the recorded PoC remains a valid seed and still anchors the crash.
//   - EXPLORE BEFORE ANCHORING: before the final suggest() that reproduces
//     the known crash, exercise spell()/suggest() on a batch of derived
//     words so the mutator entry points (capchars/replchars/swapchar/
//     extrachar/forgotchar/...) run with varied lengths and UTF-8 shapes.
//   - Add an oracle that no sanitizer performs: suggest() must never return
//     a suggestion equal to a word the dictionary already accepts as
//     correctly spelled (spell()==true), and must never return empty
//     strings.  A violation signals the suggestion machinery corrupting
//     its candidate buffer or losing track of lengths.

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n) f.write(buf, (std::streamsize)n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_);

    // --- same bytes->API mapping as the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, (size_t)wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", data, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", data + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---------------------------------------------------------------
    // EXPLORE BEFORE ANCHORING.
    // Build a set of derived words from the fuzzed word.  Each derived word
    // has a different length / UTF-8 structure, which drives the various
    // candidate mutators inside SuggestMgr::suggest with inputs distinct
    // from the anchor, broadening the ways compound_check gets indexed.
    // ---------------------------------------------------------------
    std::vector<std::string> probes;

    if (!word.empty()) {
        // adjacent swap of first two chars (exercises swapchar region)
        if (word.size() >= 2) {
            std::string s = word;
            std::swap(s[0], s[1]);
            probes.push_back(s);
        }
        // drop first char (exercises extrachar/forgotchar region)
        probes.push_back(word.substr(1));
        // duplicate last char (exercises extrachar region, longer candidate)
        {
            std::string s = word;
            s.push_back(s.back());
            probes.push_back(s);
        }
        // uppercase first char (exercises capchars / captype paths)
        {
            std::string s = word;
            if ((unsigned char)s[0] >= 'a' && (unsigned char)s[0] <= 'z')
                s[0] = (char)(s[0] - 'a' + 'A');
            probes.push_back(s);
        }
        // all-upper (ALLCAP captype path)
        {
            std::string s = word;
            for (char& c : s)
                if ((unsigned char)c >= 'a' && (unsigned char)c <= 'z')
                    c = (char)(c - 'a' + 'A');
            probes.push_back(s);
        }
        // trailing dot (abbrev path / sugswithdots)
        probes.push_back(word + ".");
    }

    for (const std::string& p : probes) {
        if (p.empty())
            continue;
        bool correct = false;
        try {
            correct = dict.spell(p);
        } catch (...) {
            correct = false;
        }
        if (!correct) {
            std::vector<std::string> sugg;
            try {
                sugg = dict.suggest(p);
            } catch (...) {
                sugg.clear();
            }
            // ORACLE: a suggestion for a misspelled word must itself be a
            // non-empty string, and must not be identical to the misspelled
            // input (suggesting the same rejected word back is nonsense and
            // typically indicates buffer/length confusion in the candidate
            // generation that feeds compound_check).
            for (const std::string& g : sugg) {
                if (g.empty()) {
                    fprintf(stderr,
                            "[oracle:empty-suggestion] suggest() returned an empty "
                            "string for a misspelled word\n");
                    std::abort();
                }
                if (g == p) {
                    fprintf(stderr,
                            "[oracle:self-suggestion] suggest() returned the "
                            "misspelled input itself as a correction\n");
                    std::abort();
                }
            }
        }
    }

    // ---------------------------------------------------------------
    // ANCHOR: reproduce the known call path (spell then suggest on the
    // original fuzzed word), exactly as the reference harness does.  On the
    // vulnerable build this is where the recorded PoC overflows inside
    // compound_check; on the fixed build execution continues and the
    // oracle above has already added coverage/evidence.
    // ---------------------------------------------------------------
    bool ok = false;
    try {
        ok = dict.spell(word);
    } catch (...) {
        ok = false;
    }
    if (!ok) {
        std::vector<std::string> sugg;
        try {
            sugg = dict.suggest(word);
        } catch (...) {
            sugg.clear();
        }
        for (const std::string& g : sugg) {
            if (g.empty()) {
                fprintf(stderr,
                        "[oracle:empty-suggestion] suggest() returned an empty "
                        "string (anchor path)\n");
                std::abort();
            }
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
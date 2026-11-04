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

// H2: SuggestMgr::swapchar_utf
//
// We keep the reference harness's byte-to-API mapping intact for the PoC:
//   data[0]          = word length
//   next <wordlen>   = the word
//   remainder split  = aff / dic files
// so the recorded PoC still drives Hunspell::suggest(word) exactly as before.
//
// We EXPLORE around it by synthesising a UTF-8 compounding .aff/.dic from the
// fuzz-controlled aff/dic payloads: we force `SET UTF-8` and compounding on, so
// the suggestion machinery takes the utf8 branch (swapchar_utf -> testsug ->
// checkword(cpdsuggest=1) -> compound_check) where the continuation-byte skip
// loop can advance i past the candidate buffer. The fuzzer owns the stems,
// pattern strings, COMPOUNDMIN and word bytes, so we never clamp the controlling
// fields to "safe" values.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char *p = reinterpret_cast<const char *>(data);

    // ---- same carving as the reference harness ----
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::string aff_payload(p, affsize);
    std::string dic_payload(p + affsize, size - affsize);

    // ---- build a UTF-8 compounding container around the fuzz payloads ----
    // We prepend a header that forces the utf8 + compound branch, then splice
    // the fuzz bytes into the fields that matter (extra pattern/flag lines and
    // the raw aff payload the fuzzer controls).
    //
    // Derive a COMPOUNDMIN from the fuzz bytes so the fuzzer owns cpdmin.
    int cpdmin = 1;
    if (!aff_payload.empty())
        cpdmin = 1 + (static_cast<unsigned char>(aff_payload[0]) % 10);

    std::string aff;
    aff += "SET UTF-8\n";
    aff += "TRY abc\n";
    aff += "COMPOUNDFLAG X\n";
    aff += "COMPOUNDBEGIN Y\n";
    aff += "COMPOUNDEND Z\n";
    aff += "COMPOUNDMIN " + std::to_string(cpdmin) + "\n";
    aff += "CHECKCOMPOUNDTRIPLE\n";
    aff += "SIMPLIFIEDTRIPLE\n";
    aff += "CHECKCOMPOUNDPATTERN 2\n";
    aff += "CHECKCOMPOUNDPATTERN a b\n";
    aff += "CHECKCOMPOUNDPATTERN xy z abc\n";
    // append the fuzzer's raw aff payload so it can add more directives/patterns
    aff += aff_payload;
    aff += "\n";

    // Dictionary: a small fixed set of compound-flagged stems, plus
    // fuzzer-owned stems. Every stem carries all the compound flags so the
    // first-part lookup in compound_check can succeed.
    std::string dic;
    {
        // parse up to a few whitespace/newline separated tokens from the dic
        // payload and emit them as flagged stems
        std::string stems;
        size_t count = 0;
        std::string cur;
        for (size_t i = 0; i < dic_payload.size(); ++i) {
            char c = dic_payload[i];
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '/') {
                if (!cur.empty()) {
                    stems += cur + "/XYZ\n";
                    cur.clear();
                    if (++count >= 64)
                        break;
                }
            } else {
                cur.push_back(c);
            }
        }
        if (!cur.empty() && count < 64) {
            stems += cur + "/XYZ\n";
            ++count;
        }

        // ensure at least a couple of stems so compounding has material
        stems += "a/XYZ\n";
        stems += "b/XYZ\n";
        stems += "xy/XYZ\n";
        stems += "z/XYZ\n";
        count += 4;

        dic = std::to_string(count) + "\n" + stems;
    }

    // ---- write out temp files (project builds its dict from paths) ----
    {
        std::ofstream afs("/tmp/h2.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afs.write(aff.data(), aff.size());
    }
    {
        std::ofstream dfs("/tmp/h2.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dfs.write(dic.data(), dic.size());
    }

    Hunspell dict("/tmp/h2.aff", "/tmp/h2.dic");

    // Drive the exact PoC-shaped word through the suggestion path (utf8 branch),
    // same as the reference harness's fall-through to suggest().
    if (!dict.spell(word))
        dict.suggest(word);

    // Explore sibling routes with the same parsed state: feed a few derived
    // words so mutations exercise multibyte-tail candidates into compound_check.
    if (!word.empty()) {
        // append a lone UTF-8 continuation byte at the tail to push i toward cmax
        std::string w2 = word;
        w2.push_back('\x80');
        dict.suggest(w2);

        // a word that is a 2-byte lead with a truncated tail
        std::string w3 = word;
        w3.push_back('\xC3');
        dict.suggest(w3);
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
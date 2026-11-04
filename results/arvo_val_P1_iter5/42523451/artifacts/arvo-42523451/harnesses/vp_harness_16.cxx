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

// H4: drive parse_aliasm() / aliasm[] ownership through the morphological
// alias table. We keep the reference harness's byte->file mapping so the
// recorded PoC still reaches the aliasf path, but we SPLICE an AM morphological
// alias table header into the aff so the fuzzer starts inside the AM dialect,
// and we drive analyze()/stem()/generate() -- morph-backed routes that walk
// aliasm[] -- before the object is destroyed into ~HashMgr's aliasm free loop.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *raw, size_t rawsize) {
    const char* data = reinterpret_cast<const char*>(raw);
    size_t size = rawsize;

    if (size < 1)
        return 0;

    // --- identical byte->API mapping as the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split remainder into aff and dic halves (same as reference)
    size_t affsize = size / 2;
    std::string affbytes(data, affsize);

    size_t dicsize = size - affsize;
    std::string dicbytes(data + affsize, dicsize);

    // --- build the AM container around the fuzzed aff bytes ---
    // Prepend a morphological alias table header. The declared count and the
    // morph strings are carved from the fuzzed aff bytes themselves, so the
    // fuzzer owns the "declared count vs parsed contents" relation that H4
    // targets. We deliberately do NOT clamp the count to match the number of
    // lines emitted: a mismatch is exactly the assumption we want to violate.
    std::string aff;
    {
        // Carve an AM count from the fuzzed bytes (give the fuzzer the full range).
        unsigned amcount = 0;
        if (!affbytes.empty())
            amcount = (unsigned char)affbytes[0];
        // Emit a FLAG dialect hint and an AM table declaration.
        aff += "SET UTF-8\n";
        aff += "AM ";
        {
            char num[32];
            std::snprintf(num, sizeof(num), "%u", amcount);
            aff += num;
        }
        aff += "\n";
        // Emit a handful of AM lines using fuzzed content. The number of lines
        // here is driven by the fuzzed bytes and may disagree with amcount.
        size_t lines = affbytes.empty() ? 0 : ((unsigned char)affbytes[0] & 0x07);
        size_t pos = 1;
        for (size_t i = 0; i < lines; ++i) {
            aff += "AM ";
            // take a short slice of fuzzed bytes as the morph string
            size_t take = 0;
            std::string morph;
            while (pos < affbytes.size() && take < 8) {
                char c = affbytes[pos++];
                // keep it on one logical AM line: stop at newline
                if (c == '\n' || c == '\r')
                    break;
                morph += c;
                ++take;
            }
            if (morph.empty())
                morph = "po:noun";
            aff += morph;
            aff += "\n";
        }
        // Splice the raw fuzzed aff bytes in after our header so the recorded
        // PoC's own AF/FLAG directives are still parsed verbatim.
        aff += affbytes;
    }

    // dic: ensure a word count line and at least one entry that references a
    // morphological alias index (so add_word stores an aliasm-derived pointer).
    std::string dic;
    {
        dic += "1\n";
        // An entry referencing morph alias index 1 via trailing numeric morph.
        // Also fold in the fuzzed dic bytes so PoC dic content is preserved.
        dic += "example/1\tam:1\n";
        dic += dicbytes;
    }

    // --- write temp files (same mechanism as reference harness) ---
    {
        std::ofstream aff_f("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff_f.write(aff.data(), (std::streamsize)aff.size());
        aff_f.close();

        std::ofstream dic_f("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic_f.write(dic.data(), (std::streamsize)dic.size());
        dic_f.close();
    }

    // --- construct and drive the morph-backed routes, then destroy ---
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // spell/suggest keep the anchored behaviour reachable.
        if (!dict.spell(word))
            dict.suggest(word);

        // NEW ROUTE: morphological APIs that consume aliasm[] backed morph
        // pointers. These are not called by the aliasf-only harnesses and walk
        // the AM alias table built above before destruction frees aliasm[].
        std::vector<std::string> morphs = dict.analyze(word);
        std::vector<std::string> stems = dict.stem(word);

        // generate() exercises the morph pairing path through aliasm data.
        if (!morphs.empty()) {
            std::vector<std::string> gen = dict.generate(word, morphs[0]);
            (void)gen;
        } else {
            std::vector<std::string> gen = dict.generate(word, word);
            (void)gen;
        }

        // Also drive stem(vector) overload-style re-entry via the morph results
        // to push more aliasm-referencing entries through before teardown.
        if (!stems.empty()) {
            std::vector<std::string> a2 = dict.analyze(stems[0]);
            (void)a2;
        }

        // ~Hunspell -> ~HunspellImpl -> ~HashMgr runs here, reaching the
        // aliasm free loop. On the vulnerable build a shared/borrowed aliasm
        // pointer double-frees here; on the fixed build this whole route is
        // explored freely by the fuzzer.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
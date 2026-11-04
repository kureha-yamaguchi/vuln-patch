#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Anchor: reproduce the reference harness byte-to-API mapping EXACTLY so the
// recorded PoC still drives Hunspell::suggest the same way.
// Explore: in addition, build a SET UTF-8 compounding dialect from the fuzz
// bytes and drive the same word through suggest() to reach
// SuggestMgr::swapchar_utf -> testsug -> checkword(cpdsuggest=1) ->
// AffixMgr::compound_check on the UTF-8 continuation-skip path (H2).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *u8data, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(u8data);

    // ---- EXACT reference-harness mapping (anchor the PoC) ----
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();

        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();

        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    }

    // ---- EXPLORATION: UTF-8 compounding dialect (H2) ----
    // Build a synthetic .aff that forces SET UTF-8 + compounding + a
    // CHECKCOMPOUNDPATTERN whose pattern lengths are carved from the fuzz
    // bytes, and a .dic whose stems carry the compound flag. The word is the
    // same PoC word (keeping the multibyte tail bytes near the end), so
    // swapchar_utf feeds re-encoded candidates into compound_check.
    {
        // Carve controlling fields from the aff region bytes.
        // COMPOUNDMIN value and pattern3 length are the levers.
        unsigned char b0 = affsize > 0 ? (unsigned char)data[0] : 1;
        unsigned char b1 = affsize > 1 ? (unsigned char)data[1] : 1;
        unsigned char b2 = affsize > 2 ? (unsigned char)data[2] : 1;

        int cpdmin = (b0 % 9) + 1;            // 1..9, full range unclamped-ish
        int plen   = (b1 % 6);                // pattern replacement length knob
        int p3len  = (b2 % 6);                // pattern3 length knob

        // Build pattern strings from fuzz bytes (multibyte-ish).
        std::string pat, pat2, pat3;
        for (int i = 0; i < plen; ++i) {
            unsigned char c = (affsize > (size_t)(3 + i)) ?
                (unsigned char)data[3 + i] : 0x61;
            if (c < 0x20) c = 0x61 + (c % 26);
            pat.push_back((char)c);
        }
        for (int i = 0; i < p3len; ++i) {
            unsigned char c = (affsize > (size_t)(9 + i)) ?
                (unsigned char)data[9 + i] : 0x62;
            if (c < 0x20) c = 0x61 + (c % 26);
            pat3.push_back((char)c);
        }
        pat2 = pat.empty() ? std::string("a") : pat;

        std::ostringstream aff;
        aff << "SET UTF-8\n";
        aff << "TRY abc\n";
        aff << "COMPOUNDFLAG X\n";
        aff << "COMPOUNDMIN " << cpdmin << "\n";
        aff << "CHECKCOMPOUNDTRIPLE\n";
        aff << "SIMPLIFIEDTRIPLE\n";
        aff << "ONLYMAXDIFF\n";
        if (!pat.empty() && !pat3.empty()) {
            // pattern replacement longer than pattern3 grows st beyond word
            aff << "CHECKCOMPOUNDPATTERN 1\n";
            aff << "CHECKCOMPOUNDPATTERN " << pat3 << " " << pat2
                << " " << pat << "\n";
        }

        std::ofstream afff("/tmp/testu.aff",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string affs = aff.str();
        afff.write(affs.data(), affs.size());
        afff.close();

        // Build .dic with a handful of compound-flag-carrying stems derived
        // from the dic region bytes, plus fixed anchors.
        std::ostringstream dic;
        std::vector<std::string> stems;
        stems.push_back("a/X");
        stems.push_back("ab/X");
        stems.push_back("abc/X");

        const char* drest = data + affsize;
        size_t dsz = size - affsize;
        // carve up to 3 extra stems from the dic bytes
        size_t pos = 0;
        for (int s = 0; s < 3 && pos < dsz; ++s) {
            std::string stem;
            while (pos < dsz && drest[pos] != '\n' && stem.size() < 16) {
                unsigned char c = (unsigned char)drest[pos++];
                if (c == '/' || c == '\r' || c < 0x20) { pos++; continue; }
                stem.push_back((char)c);
            }
            if (pos < dsz) pos++;
            if (!stem.empty()) {
                stem += "/X";
                stems.push_back(stem);
            }
        }

        dic << stems.size() << "\n";
        for (size_t i = 0; i < stems.size(); ++i)
            dic << stems[i] << "\n";

        std::ofstream dicf("/tmp/testu.dic",
            std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string dics = dic.str();
        dicf.write(dics.data(), dics.size());
        dicf.close();

        Hunspell udict("/tmp/testu.aff", "/tmp/testu.dic");

        // Drive the SAME PoC word through the UTF-8 compounding dialect.
        // This hits swapchar_utf -> testsug -> checkword(1) -> compound_check.
        if (!udict.spell(word))
            udict.suggest(word);

        // Also drive candidate-ish variants: the word with its multibyte
        // tail preserved but padded, so cmax drifts relative to pattern3.
        if (!word.empty()) {
            std::string w2 = word + word.substr(word.size() / 2);
            if (!udict.spell(w2))
                udict.suggest(w2);
        }
    }

    return 0;
}
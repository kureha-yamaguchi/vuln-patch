#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>
#include <hunspell/hunspell.hxx>

// H6: HashMgr::add_word() — normal dic words referencing an AF alias index,
// so one aliasf[] buffer is shared across many hentries and stored by add_word.
//
// We keep the reference harness's byte-to-API mapping so the recorded PoC still
// reaches the anchored crash site: first byte = word length, then the word, then
// the remainder split in half into aff and dic files.
//
// EXPLORE: before that anchored call, we synthesise a second, independently
// scaffolded Hunspell instance whose aff carries an AF table (built from the
// fuzz bytes) and whose dic has a fuzzer-controlled number of words all pointing
// at the SAME alias index. That drives add_word along the borrowed-pointer path
// and then destroys the object, exercising the ownership assumption at the
// insertion side rather than only at the decode/free site.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), (std::streamsize)s.size());
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // ---- Reference-harness mapping (ANCHOR), kept byte-for-byte ----
    int wordlen = data[0];
    const char* p = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || (size_t)wordlen > rem)
        return 0;

    std::string word(p, (size_t)wordlen);
    p += wordlen;
    rem -= wordlen;

    size_t affsize = rem / 2;
    std::string affbytes(p, affsize);
    size_t dicsize = rem - affsize;
    std::string dicbytes(p + affsize, dicsize);

    // ---- EXPLORE FIRST: H6 scaffold driven by fuzz bytes ----
    // Build an AF-alias aff file and a dic where N words share one alias index.
    // Controlling fields carved explicitly and left to the full fuzzer range.
    {
        // Carve controlling fields from the aff slice (fall back gracefully).
        unsigned char c_flagtype = affbytes.size() > 0 ? (unsigned char)affbytes[0] : 0;
        unsigned char c_afcount  = affbytes.size() > 1 ? (unsigned char)affbytes[1] : 1;
        unsigned char c_wordcnt  = affbytes.size() > 2 ? (unsigned char)affbytes[2] : 3;
        unsigned char c_index    = affbytes.size() > 3 ? (unsigned char)affbytes[3] : 1;

        // Flag dialect selection (whole range exposed).
        std::string aff;
        switch (c_flagtype & 3) {
            case 0: aff += "FLAG num\n"; break;
            case 1: aff += "FLAG long\n"; break;
            case 2: aff += "FLAG UTF-8\n"; break;
            default: break; // default byte flags
        }

        // AF table. Declared count is whatever the fuzzer gives (not clamped),
        // so count-vs-contents mismatch (H3-adjacent) is also reachable here.
        int declared = (int)c_afcount;
        aff += "AF " + std::to_string(declared) + "\n";

        // Emit a handful of AF rows; their content taken from fuzz tail so the
        // decoded flag vectors (and possible ONLYUPCASEFLAG overlap / bad
        // indices) are fuzzer-controlled.
        size_t tailoff = 4;
        int rows = declared;
        if (rows < 0) rows = 0;
        if (rows > 8) rows = 8; // keep per-input work small
        for (int i = 0; i < rows; ++i) {
            std::string row;
            if (tailoff < affbytes.size()) {
                size_t take = affbytes.size() - tailoff;
                if (take > 6) take = 6;
                row.assign(affbytes.data() + tailoff, take);
                tailoff += take;
            }
            if (row.empty())
                row = std::to_string(1 + (i & 7));
            // strip embedded newlines so each row stays one line
            for (char& ch : row) if (ch == '\n' || ch == '\r') ch = '1';
            aff += "AF " + row + "\n";
        }

        // Also append whatever aff bytes remain, so other aff directives the
        // fuzzer discovers get parsed (keeps the dialect explorable).
        if (tailoff < affbytes.size())
            aff.append(affbytes.data() + tailoff, affbytes.size() - tailoff);

        // Shared alias index used by all words (whole byte range exposed).
        int idx = (int)c_index;

        // dic: count line + N words that all reference the SAME alias index,
        // forcing add_word to store the same aliasf[idx] pointer repeatedly.
        int nwords = (int)c_wordcnt;
        if (nwords < 1) nwords = 1;
        if (nwords > 16) nwords = 16; // small per-input work
        std::string dic;
        dic += std::to_string(nwords) + "\n";
        for (int i = 0; i < nwords; ++i) {
            // base word varies but all share the alias index after '/'
            dic += "word";
            dic += (char)('a' + (i % 26));
            dic += "/";
            dic += std::to_string(idx);
            dic += "\n";
        }

        write_file("/tmp/h6.aff", aff);
        write_file("/tmp/h6.dic", dic);

        {
            Hunspell d("/tmp/h6.aff", "/tmp/h6.dic");
            // Drive the parsed state a little; also exercises hentry lookups
            // that walk the shared-astr entries before destruction.
            std::string probe = word.empty() ? std::string("worda") : word;
            if (!d.spell(probe))
                d.suggest(probe);
            // Destructor runs here: HashMgr::free_table() + ~HashMgr aliasf loop
            // over the shared borrowed pointers stored by add_word.
        }
    }

    // ---- ANCHOR: reproduce the reference-harness path exactly ----
    write_file("/tmp/test.aff", affbytes);
    write_file("/tmp/test.dic", dicbytes);

    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    }

    return 0;
}
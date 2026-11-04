#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <hunspell/hunspell.hxx>

// H4 variant: drive the PoC bytes through the suggest path (anchor), but also
// open NEW routes into the same region via public entry points no accepted
// harness calls: analyze() and stem(). We additionally splice fuzz-owned
// REP / MAP / COMPOUNDFLAG tables into the .aff so SuggestMgr::replchars /
// mapchars / twowords feed .aff-controlled-length substrings into
// AffixMgr::compound_check (the H4 sibling site).

static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (len)
        f.write(buf, len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // ---- EXACT reference byte-to-API mapping for the PoC ------------------
    // first byte = length of the word (signed char, as in the reference)
    int wordlen = data[0];     // NOTE: signed, matches reference semantics
    ++data;
    --size;

    // reference compares a signed int to a size_t; mirror that, but guard
    // against the negative-length std::string ctor which is a harness bug
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, (size_t)wordlen);
    data += wordlen;
    size -= wordlen;

    // Remaining bytes split into aff and dic, exactly like the reference.
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbytes = data;
    const char* dicbytes = data + affsize;

    // ---- Build the H4 variant .aff container -----------------------------
    // Prepend fuzz-owned REP / MAP tables and a COMPOUNDFLAG so that the
    // replchars / mapchars / twowords generators in SuggestMgr::suggest feed
    // substrings whose lengths come from these tables into compound_check.
    //
    // We derive the table entries from the fuzz bytes so libFuzzer can mutate
    // them, but keep the overall container shape fixed so we start inside the
    // right dialect. The original fuzz-owned .aff bytes are appended verbatim
    // afterwards so the PoC's own .aff directives still take effect.
    {
        std::string aff;
        aff.reserve(affsize + 128);

        // A compound flag so first-word lookups can go deeper.
        aff += "COMPOUNDFLAG A\n";
        aff += "COMPOUNDMIN 1\n";

        // One REP entry whose replacement length is fuzz-controlled.
        // Use the first aff bytes (if any) to pick short tokens.
        unsigned char r0 = affsize > 0 ? (unsigned char)affbytes[0] : 'a';
        unsigned char r1 = affsize > 1 ? (unsigned char)affbytes[1] : 'b';
        // keep tokens ASCII-letter-ish and non-whitespace
        char ca = 'a' + (r0 % 26);
        char cb = 'a' + (r1 % 26);
        aff += "REP 1\n";
        aff += "REP ";
        aff += ca;
        aff += ' ';
        aff += cb;
        aff += cb; // replacement longer than search -> length-shifting
        aff += '\n';

        // One MAP entry so mapchars produces alternate-length candidates.
        char cc = 'a' + ((r0 ^ r1) % 26);
        aff += "MAP 1\n";
        aff += "MAP ";
        aff += ca;
        aff += cc;
        aff += '\n';

        // Append the fuzz-owned aff bytes verbatim (PoC .aff directives).
        aff.append(affbytes, affsize);

        write_file("/tmp/test.aff", aff.data(), aff.size());
    }

    // ---- Build the dic: inject a stem carrying the compound flag ----------
    {
        std::string dic;
        dic.reserve(dicsize + 64);
        // A tiny dictionary header + one stem with the compound flag, then the
        // fuzz-owned dic bytes appended so the PoC's own dic content applies.
        // Hunspell tolerates a leading count line; the fuzz bytes may also
        // carry their own. We simply prepend a guaranteed compound-flagged
        // stem so first-word lookup can succeed and execution goes deeper.
        dic += "2\n";
        dic += "abc/A\n";
        dic.append(dicbytes, dicsize);

        write_file("/tmp/test.dic", dic.data(), dic.size());
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ---- NEW ROUTES first (run on the fixed build, explore fresh code) ----
    // analyze() and stem() are public entry points no accepted harness calls;
    // they reach the morphological / lookup side of the region through a
    // different string construction than suggest().
    {
        std::vector<std::string> a = dict.analyze(word);
        (void)a;
        std::vector<std::string> s = dict.stem(word);
        (void)s;
    }

    // ---- ANCHOR: reproduce the PoC mapping exactly ------------------------
    // spell() then suggest(), same as the reference harness, so the recorded
    // PoC still drives compound_check via the suggest path.
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}
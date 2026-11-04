/* H2: FLAG UTF-8 branch of HashMgr::decode_flags -> ONLYUPCASEFLAG alias double-free */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/*
 * Root cause (H2): in FLAG UTF-8 mode, decode_flags() runs each AF alias
 * value through u8_u16, producing a 16-bit flag. U+FFE7 (EF BF A7) decodes
 * to 65511 == ONLYUPCASEFLAG and is stored in aliasf[] unchecked. A dic word
 * that references that alias ("/1") shares the aliasf[] pointer. free_table()
 * then frees the shared vector because TESTAFF(astr, ONLYUPCASEFLAG) holds,
 * and ~HashMgr() frees aliasf[] again -> double free.
 *
 * This harness builds a UTF-8 FLAG container in the harness and lets the
 * fuzzer own the alias flag characters (the AF value). We diverge from the
 * reference harness by:
 *   - forcing SET UTF-8 / FLAG UTF-8 scaffold so the UTF-8 decode branch runs,
 *   - splicing fuzz bytes into the AF alias value field,
 *   - driving the parsed state through multiple public entry points
 *     (spell, add_dic for a *second* HashMgr instance -> H7-style second
 *     destructor run, stem) before destruction reaches ~HashMgr.
 *
 * add_dic is used to construct an extra HashMgr from the same aff/dic so the
 * sentinel-alias double-free can manifest in a second m_HMgrs[] entry too.
 */

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), static_cast<std::streamsize>(s.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping for the main input:
       first byte = word length, then word bytes. */
    size_t pos = 0;
    int wordlen = static_cast<unsigned char>(data[pos]);
    ++pos;
    if (static_cast<size_t>(wordlen) > size - pos)
        return 0;

    std::string word(reinterpret_cast<const char*>(data + pos), wordlen);
    pos += wordlen;

    /* The remainder is the fuzzer-owned alias-flag payload. This is the
       controlling field for the UTF-8 decode_flags branch: do NOT clamp it
       to anything "safe" -- let the fuzzer place arbitrary UTF-8 (including
       EF BF A7 = U+FFE7 = 65511 = ONLYUPCASEFLAG) into the AF value. */
    std::string aliasflag(reinterpret_cast<const char*>(data + pos), size - pos);
    if (aliasflag.empty())
        aliasflag = "\xef\xbf\xa7"; /* default seed toward the sentinel */

    /* Build the FLAG UTF-8 container around the fuzzed alias value. */
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "FLAG UTF-8\n";
    aff += "AF 1\n";
    aff += "AF ";
    aff += aliasflag;
    aff += "\n";

    /* dic references alias index 1 via /1, sharing the aliasf[] pointer. */
    std::string dic;
    dic += "1\n";
    dic += "w/1\n";

    write_file("/tmp/h2.aff", aff);
    write_file("/tmp/h2.dic", dic);

    /* A second dic to exercise add_dic (extra HashMgr in m_HMgrs). */
    std::string dic2 = "1\nx/1\n";
    write_file("/tmp/h2b.dic", dic2);

    Hunspell dict("/tmp/h2.aff", "/tmp/h2.dic");

    /* Drive real work through the parsed state before destruction. */
    if (!word.empty()) {
        if (!dict.spell(word)) {
            dict.suggest(word);
            dict.stem(word);
            dict.analyze(word);
        }
    } else {
        dict.spell("w");
        dict.suggest("w");
    }

    /* New route: add a second dictionary built from the same aff dialect,
       constructing another HashMgr that re-parses the sentinel alias. Each
       m_HMgrs[] entry is destroyed in ~HunspellImpl, so the shared sentinel
       alias can double-free in the second instance too (H7-adjacent). */
    dict.add_dic("/tmp/h2b.dic");
    dict.spell("x");
    dict.spell(word.empty() ? std::string("w") : word);

    /* Destruction of `dict` runs ~HunspellImpl -> ~HashMgr -> free_table,
       the anchored region for this crash. */
    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
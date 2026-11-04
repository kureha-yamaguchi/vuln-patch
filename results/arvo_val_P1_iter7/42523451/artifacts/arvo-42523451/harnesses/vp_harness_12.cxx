/* H9: AffixMgr::parse_affix / HashMgr::decode_flag — affix continuation
 * classes that reference an AF alias whose decoded flag equals the internal
 * ONLYUPCASEFLAG sentinel (65511). The SFX/PFX continuation flag is decoded
 * through the same decode_flag path; an aliased continuation ("/1") shares the
 * aliasf vector, which free_table then frees because it carries the sentinel,
 * and ~HashMgr frees it again.
 *
 * New route into the region: drives the parsed state through stem() and
 * generate() (affix-expansion entry points that walk continuation classes /
 * aliflags) before the anchored destructor, instead of only spell/suggest.
 */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Build an .aff that forces FLAG num and an AF alias table containing a
// sentinel-equal flag, plus a fuzzer-controlled SFX/PFX block referencing the
// alias through a continuation ("/1"). The fuzzer owns the affix rule bodies
// and the alias flag values.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    // same bytes->API mapping as the reference harness: first byte = word len.
    int wordlen = (int)(int8_t)data[0];
    const uint8_t* p = data + 1;
    size_t rem = size - 1;
    if (wordlen < 0 || (size_t)wordlen > rem)
        return 0;

    std::string word((const char*)p, (size_t)wordlen);
    p += wordlen;
    rem -= wordlen;

    // Split the remaining bytes into an aff-body part and a dic-body part.
    size_t affsize = rem / 2;
    std::string affbody((const char*)p, affsize);
    std::string dicbody((const char*)(p + affsize), rem - affsize);

    // Carve the controlling alias flag field from the fuzz bytes. We expose the
    // raw value to libFuzzer (no clamp): the aff header is fixed so we start
    // inside the FLAG num dialect, and the alias flag comes straight from the
    // input so mutations can reach 65511 / -25 / comma lists.
    // Use the first few dic bytes (if any) to pick the alias flag text.
    std::string aliasflag;
    if (!dicbody.empty()) {
        // take the first line fragment up to newline as the alias flag text
        size_t nl = dicbody.find('\n');
        aliasflag = dicbody.substr(0, nl == std::string::npos ? dicbody.size() : nl);
        // keep it short and strip embedded NULs for sanity
        if (aliasflag.size() > 16)
            aliasflag.resize(16);
    }
    if (aliasflag.empty())
        aliasflag = "-25"; // default wraps to 65511 in num mode

    // Assemble the .aff container: fixed header to select the dialect, then the
    // AF alias table with the fuzzer-controlled sentinel, then the fuzzer's own
    // affix-rule body spliced in. The SFX continuation "/1" below references
    // alias index 1 and is the H9 shared-pointer route.
    std::string aff;
    aff += "FLAG num\n";
    aff += "AF 2\n";
    aff += "AF " + aliasflag + "\n";   // alias index 1 -> may decode to 65511
    aff += "AF 2\n";                   // alias index 2
    // fuzzer-controlled affix body (lets mutations shape PFX/SFX blocks)
    aff += affbody;
    aff += "\n";
    // a deterministic SFX block whose added entry references alias 1 via a
    // continuation class, so the produced hentry shares aliasf[0].
    aff += "SFX A Y 1\n";
    aff += "SFX A 0 s/1 .\n";
    // a PFX variant too, exercising the prefix continuation path.
    aff += "PFX B Y 1\n";
    aff += "PFX B 0 re/1 .\n";

    // Assemble the .dic: a word referencing the SFX/PFX classes and the alias.
    std::string dic;
    dic += "4\n";
    dic += "testword/AB\n";
    dic += "capword/1\n";       // direct alias reference
    dic += word.empty() ? std::string("sample\n") : (word + "/A\n");
    // splice remaining fuzzer bytes as an extra dic line (owner of mutations)
    dic += dicbody;
    dic += "\n";

    // Write the in-memory containers to the paths the ctor expects.
    {
        std::ofstream a("/tmp/h9.aff",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        a.write(aff.data(), (std::streamsize)aff.size());
    }
    {
        std::ofstream d("/tmp/h9.dic",
                        std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        d.write(dic.data(), (std::streamsize)dic.size());
    }

    // Construct the dictionary: this parses the aff (parse_aliasf / parse_affix,
    // decode_flag over continuation classes) and runs load_tables.
    Hunspell dict("/tmp/h9.aff", "/tmp/h9.dic");

    // Drive the parsed state through affix-expansion entry points that walk the
    // continuation/aliflags machinery -- a route the generic spell/suggest-only
    // harnesses do not take -- BEFORE the destructor fires.
    std::string probe = word.empty() ? std::string("testword") : word;

    std::vector<std::string> stems = dict.stem(probe);
    if (!stems.empty()) {
        // generate from the first stem using the probe as the example word,
        // exercising morphological generation over the aliased affix classes.
        dict.generate(probe, stems[0]);
    }
    dict.analyze(probe);

    // also exercise the anchored generic path so the recorded PoC still flows
    if (!dict.spell(probe))
        dict.suggest(probe);

    // ~Hunspell -> ~HunspellImpl -> ~AffixMgr/~HashMgr runs here.
    return 0;
}
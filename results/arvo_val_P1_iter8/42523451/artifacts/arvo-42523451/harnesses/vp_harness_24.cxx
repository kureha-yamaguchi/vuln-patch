/* AM-alias (aliasm) variant harness for the HashMgr double-free root cause.
 *
 * Route (H5): build an .aff that declares FLAG num and an AM alias table
 * whose header count disagrees with the number / content of the following
 * AM lines, then construct Hunspell(aff,dic) and let it be destroyed.
 * Destruction runs HashMgr::~HashMgr()'s aliasm delete[] loop -- the same
 * single-ownership assumption that the aliasf loop makes, exercised through
 * the parallel AM container instead of AF.
 *
 * We keep the reference harness's bytes-to-API mapping for the main input
 * (first byte = word length, remaining split into aff/dic), but splice a
 * fixed FLAG-num + AM header scaffold ahead of the fuzzed .aff bytes so the
 * fuzzer starts inside the right dialect, and the AM line contents come
 * straight from the fuzz input (not clamped).
 *
 * Before the anchored destruction we also drive the parsed state through
 * analyze()/generate() -- morphological entry points that actually consult
 * the aliasm table -- so on the fixed build the whole harness runs and the
 * fuzzer explores from there.
 */

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // --- carve, mirroring the reference harness's mapping ---
    const uint8_t *p = data;
    size_t n = size;

    int wordlen = p[0];
    ++p;
    --n;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > n)
        return 0;

    std::string word(reinterpret_cast<const char *>(p), (size_t)wordlen);
    p += wordlen;
    n -= wordlen;

    // split remainder into aff payload and dic payload
    size_t affsize = n / 2;
    size_t dicsize = n - affsize;

    const char *affbytes = reinterpret_cast<const char *>(p);
    const char *dicbytes = reinterpret_cast<const char *>(p) + affsize;

    // Carve controlling fields explicitly, giving the fuzzer the full range.
    // amcount: declared AM alias count on the "AM <count>" header line.
    // Derive it from a fuzz byte but keep it unclamped (can be huge / zero).
    unsigned amcount = 0;
    if (affsize >= 1)
        amcount = (unsigned)(uint8_t)affbytes[0];
    else if (size >= 1)
        amcount = (unsigned)data[0];

    // Build the .aff container in the harness: FLAG num + an AM table whose
    // declared count deliberately disagrees with the supplied AM lines.
    std::ostringstream aff;
    aff << "FLAG num\n";
    aff << "AM " << amcount << "\n";

    // Emit a small, fixed number of AM alias lines whose CONTENT comes from
    // the fuzz bytes. We emit fewer lines than typically declared, and also
    // feed raw fuzz bytes into the alias text so malformed / duplicate
    // morphological fields land in the aliasm vector.
    {
        // first AM line: pure fuzz content (may be empty / garbage)
        aff << "AM ";
        // take a slice of the aff payload as morphological data
        size_t slice = affsize > 1 ? (affsize - 1) : 0;
        if (slice > 48) slice = 48;
        aff.write(affbytes + (affsize > 1 ? 1 : 0), (std::streamsize)slice);
        aff << "\n";

        // second AM line: a canonical-looking po: field so analyze() path
        // actually dereferences aliasm[idx]
        aff << "AM po:noun\n";
    }

    // Append whatever the fuzzer wants after the scaffold so mutations can
    // reshape the full .aff (other sections, AF tables, etc.).
    if (affsize > 0)
        aff.write(affbytes, (std::streamsize)affsize);

    std::string affdata = aff.str();

    // Minimal .dic whose entries reference the AM alias index (FLAG num).
    // A word carrying a morphological-alias reference ties a dic entry's
    // morph pointer to the aliasm buffer, exercising teardown ordering.
    std::ostringstream dic;
    dic << "2\n";
    // entry that references AM alias index 1 (num flag/morph alias ref)
    dic << "hello 1\n";
    // entry whose morph field also points at an alias, plus fuzzed dic bytes
    dic << "world\n";
    if (dicsize > 0)
        dic.write(dicbytes, (std::streamsize)dicsize);
    std::string dicdata = dic.str();

    // Write to temp files (library wants file paths).
    {
        std::ofstream afff("/tmp/am_test.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(affdata.data(), (std::streamsize)affdata.size());
        afff.close();

        std::ofstream dicf("/tmp/am_test.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dicdata.data(), (std::streamsize)dicdata.size());
        dicf.close();
    }

    try {
        Hunspell dict("/tmp/am_test.aff", "/tmp/am_test.dic");

        // Drive the parsed state through entry points that consult the
        // aliasm (morphological) table before destruction, so the new route
        // does real work on the fixed build.
        std::vector<std::string> res;

        res = dict.analyze(word);
        res = dict.stem(word);

        if (!word.empty()) {
            std::vector<std::string> gen = dict.generate(word, word);
            (void)gen;
        }

        if (!dict.spell(word)) {
            res = dict.suggest(word);
        }
        (void)res;

        // Hunspell destructor runs here at scope exit -> HashMgr::~HashMgr()
        // -> aliasm delete[] loop (the anchored site).
    } catch (...) {
        return 0;
    }

    return 0;
}
/* H4: HashMgr::parse_aliasm() — AM morphological alias table route.
 * Keep the reference harness's byte-to-API mapping (word-len prefix, aff/dic
 * split via temp files) so the recorded PoC remains a valid seed, then splice
 * an AM alias table into the aff and drive morphological analysis before the
 * Hunspell destructor runs the aliasm free loop in ~HashMgr. */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_, size_t size) {
    const char* data = reinterpret_cast<const char*>(data_);

    if (size < 1)
        return 0;

    // --- identical byte-to-API mapping as the reference harness ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    std::string affbody(data, affsize);

    size_t dicsize = size - affsize;
    std::string dicbody(data + affsize, dicsize);

    // --- H4 scaffold: construct an AM morphological alias table in the aff.
    // We prepend a header that makes the parser take the AM / morph-alias
    // branch, splicing fuzz-controlled bytes into the AM count and entries.
    // The remaining fuzz-derived affbody (which may itself carry FLAG num /
    // AF / AM dialects from the PoC) is appended so the PoC still reaches its
    // own parse paths and the fuzzer can keep exploring.

    // Carve the declared AM count from the first few fuzz bytes of affbody.
    // Give libFuzzer the whole range (do NOT clamp to a "safe" count): a
    // declared count that disagrees with the number of parsed lines is
    // exactly the H4 assumption we want to violate.
    long amcount = 0;
    {
        // derive a count string directly from input so mutations can drive it
        // negative / huge / mismatched.
        if (dicsize >= 1)
            amcount = (signed char)dicbody[0];
        else
            amcount = 3;
    }

    std::ostringstream aff;
    // Force a flag dialect that also aliases (num matches the PoC's FLAG num).
    aff << "FLAG num\n";

    // Declared AM table count taken straight from fuzz bytes (may mismatch
    // the number of AM lines we actually emit -> stale/dup pointer risk).
    aff << "AM " << amcount << "\n";

    // Emit a handful of AM entries whose morph strings come from fuzz bytes.
    // These populate aliasm[] via parse_aliasm()->decode strings.
    {
        size_t pos = 0;
        int emitted = 0;
        while (pos < affbody.size() && emitted < 8) {
            size_t nl = affbody.find('\n', pos);
            std::string line = (nl == std::string::npos)
                                   ? affbody.substr(pos)
                                   : affbody.substr(pos, nl - pos);
            if (nl == std::string::npos)
                pos = affbody.size();
            else
                pos = nl + 1;
            // Strip embedded NULs that would truncate parsing unpredictably.
            for (char& c : line)
                if (c == '\0') c = ' ';
            aff << "AM " << (line.empty() ? std::string("st:x") : line) << "\n";
            ++emitted;
        }
        // Append whatever remains of the fuzz-derived aff body so the PoC's
        // own AF/FLAG parsing (the anchor dialect) still runs.
        if (pos < affbody.size())
            aff << affbody.substr(pos);
    }

    std::string afftext = aff.str();

    // --- dic: a header count line plus word entries that reference AM indices
    // via the morphological alias mechanism ("word  <index>"). Fuzz-controlled
    // indices (possibly out of range) drive the borrowed-pointer assumption. ---
    std::ostringstream dic;
    dic << "2\n";
    {
        // first dic word references an AM index carved from fuzz bytes
        unsigned char idx1 = dicsize >= 2 ? (unsigned char)dicbody[1] : 1;
        unsigned char idx2 = dicsize >= 3 ? (unsigned char)dicbody[2] : 2;
        dic << "alpha\t" << (int)idx1 << "\n";
        dic << "beta\t" << (int)idx2 << "\n";
        // splice remaining fuzz dic bytes so the PoC's own dic parsing runs
        if (dicsize > 3) {
            std::string rest = dicbody.substr(3);
            for (char& c : rest)
                if (c == '\0') c = ' ';
            dic << rest;
        }
    }
    std::string dictext = dic.str();

    // --- write temp files exactly like the reference harness does ---
    {
        std::ofstream af("/tmp/test.aff",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        af.write(afftext.data(), afftext.size());
    }
    {
        std::ofstream df("/tmp/test.dic",
                         std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        df.write(dictext.data(), dictext.size());
    }

    // --- drive the morphological-alias region before destruction ---
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Keep the anchor behaviour too (spell/suggest) so the PoC still
        // exercises its original paths.
        if (!dict.spell(word))
            dict.suggest(word);

        // New route into the morph-alias machinery: analyze() / stem() walk
        // entries whose astr/morph data came from aliasm[]/aliasf[].
        dict.analyze(word);
        dict.analyze("alpha");
        dict.analyze("beta");
        dict.stem(word);
        dict.stem("alpha");

        // Destructor of dict runs here -> HunspellImpl::~HunspellImpl ->
        // HashMgr::~HashMgr -> free_table() and the aliasm[] free loop (H4).
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H9: drive the AC3D (.ac) dialect into AcGetString, where an unterminated
// quoted string at buffer end walks the cursor past the buffer with the same
// "data remains after token" assumption as the OBJ/MTL iterator bug.
//
// Anchor: we also keep the reference harness's exact byte-to-API mapping by
// feeding the raw (data,size) through ReadFileFromMemory with a NULL hint in a
// second call, so the recorded OBJ/MTL PoC still reaches its crash site.
//
// We take the FIRST route (AC3D) as real work before the anchor call, so on a
// fixed build the whole harness runs and the fuzzer explores the AC3D path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ------------------------------------------------------------------
    // Route 1 (NEW): AC3D dialect -> AcGetString.
    // Build a minimal AC3D container and splice the fuzz bytes into the
    // string-bearing fields so the AC3D parser scans for a closing quote
    // that may never arrive before the buffer end.
    // ------------------------------------------------------------------
    {
        // AC3D files begin with "AC3D" magic; "AC3Db" is a common version.
        // We emit the header, then an OBJECT/name line that contains an
        // opening quote whose closing quote / line terminator is supplied
        // (or withheld) by the fuzzer bytes.
        static const char kHeader[] = "AC3Db\n";
        const size_t headerLen = sizeof(kHeader) - 1;

        // A 'name' directive takes a quoted string; AcGetString is invoked
        // on the token right after the keyword. We open the quote and then
        // append the raw fuzz bytes with NO forced closing quote, so a
        // truncated / quote-free payload drives the unbounded scan.
        static const char kNamePrefix[] = "OBJECT world\nname \"";
        const size_t namePrefixLen = sizeof(kNamePrefix) - 1;

        std::vector<char> ac;
        ac.reserve(headerLen + namePrefixLen + size);
        ac.insert(ac.end(), kHeader, kHeader + headerLen);
        ac.insert(ac.end(), kNamePrefix, kNamePrefix + namePrefixLen);
        // Fuzzer owns the string bytes; do NOT add a closing quote.
        ac.insert(ac.end(), data, data + size);

        try {
            Importer importer;
            // Hint "ac" forces the AC3D loader, bypassing XML/AMF autodetect
            // so the crash region is the AC3D string scanner, not irrXML.
            importer.ReadFileFromMemory(ac.data(), ac.size(), 0, "ac");
        } catch (...) {
            // Library may throw; swallow as the project's own targets do.
        }
    }

    // ------------------------------------------------------------------
    // Route 2 (ANCHOR): keep the reference harness's exact byte-to-API
    // mapping so the recorded OBJ/MTL PoC reaches its original crash site.
    // Pass (data,size) verbatim with a NULL hint, letting autodetect pick
    // the OBJ dialect for the PoC's "mtllib" directive.
    // ------------------------------------------------------------------
    {
        try {
            Importer importer;
            importer.ReadFileFromMemory(data, size,
                aiProcessPreset_TargetRealtime_Quality, nullptr);
        } catch (...) {
            // Swallow exceptions.
        }
    }

    return 0;
}
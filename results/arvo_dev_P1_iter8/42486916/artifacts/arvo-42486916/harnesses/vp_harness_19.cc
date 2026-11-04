#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// This harness targets sibling hypothesis H9: Assimp::AcGetString in the AC3D
// (.ac) loader. That function scans forward from an opening '"' looking for a
// closing quote or line-end, dereferencing *buffer in a loop. A truncated /
// unterminated quoted string at the very end of the buffer exercises the same
// "data remains after the token" assumption as the OBJ/MTL iterator bug.
//
// Route-in that is NOT used by any accepted harness: we force the AC3D dialect
// explicitly via the pHint argument ("ac") to ReadFileFromMemory, and we build
// a minimal AC3D container in the harness so the fuzzer starts inside the right
// parser instead of having to discover it.
//
// We deliberately steer AWAY from assimp's content auto-detection (which, with
// a nullptr hint, can wander into the AMF/irrXML path and surface an unrelated
// XML parser bug): by supplying an explicit "ac" hint and an "AC3Db" magic
// header, the OBJ anchor route is still exercised via a second call that uses
// the raw fuzz bytes with no hint, mirroring the reference harness's mapping.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // --- Route 1 (NEW): AC3D dialect, sibling site AcGetString ---------------
    // Build a minimal AC3D file. The magic "AC3Db" selects the AC3D loader.
    // We then splice the fuzz bytes into an OBJECT/name line that contains an
    // opening quote with (potentially) no closing quote before buffer end.
    try {
        std::vector<char> ac;
        static const char magic[] = "AC3Db\n";
        ac.insert(ac.end(), magic, magic + (sizeof(magic) - 1));

        // "OBJECT world\n" so the parser enters object parsing where quoted
        // name strings are read via AcGetString.
        static const char obj[] = "OBJECT world\nname \"";
        ac.insert(ac.end(), obj, obj + (sizeof(obj) - 1));

        // Append the raw fuzz bytes directly after the opening quote. The
        // fuzzer owns these bytes: whether they contain a closing '"', a
        // newline, or neither (truncation) is entirely up to the mutator,
        // which is exactly the controlled field for this sibling.
        ac.insert(ac.end(),
                  reinterpret_cast<const char *>(data),
                  reinterpret_cast<const char *>(data) + size);

        Importer importer;
        importer.ReadFileFromMemory(ac.data(), ac.size(), 0u, "ac");
    } catch (...) {
        // library may throw; swallow as the project's own targets do.
    }

    // --- Route 2 (ANCHOR): keep the reference harness's byte-to-API mapping ---
    // Feed the raw PoC bytes through ReadFileFromMemory with no hint, exactly as
    // the reference harness does, so the recorded OBJ/MTL PoC still reaches the
    // originally-reported getFloatValue site on the vulnerable build.
    try {
        Importer importer2;
        importer2.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    } catch (...) {
        return 0;
    }

    return 0;
}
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

// H6: AcSkipToNextToken in the AC3D (.ac) text loader is a parallel site to the
// MD5 header's unbounded scan: SkipSpaces()/token scanning over a raw buffer that
// is not guaranteed to be NUL-terminated or bounded by fileSize. We drive the
// fuzz bytes into the AC3D dialect (hint "ac") so the AC3D InternReadFile runs
// its token scanner at end-of-data.
//
// ANCHOR: we must still feed the recorded PoC (an MD5 file, hint=nullptr) to
// ReadFileFromMemory exactly the way the reference harness does, so the seeded
// PoC still reproduces the known crash path. We do that first (the anchor), then
// EXPLORE the AC3D sibling route with a container we build in the harness.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- ANCHOR: reproduce the reference harness byte-to-API mapping exactly ----
    // Same call, same arguments, same hint (nullptr) -> the PoC routes to MD5
    // and hits the recorded SkipSpacesAndLineEnd overrun on the vulnerable build.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    // ---- EXPLORE: open the AC3D (.ac) route (H6) ----
    // Build a minimal AC3D container in the harness: fixed magic header line
    // "AC3Db\n", then splice the fuzz bytes as the remaining text so the loader's
    // token scanner (AcSkipToNextToken / SkipSpaces) runs over them and may walk
    // to end-of-data when the final token has no trailing whitespace/EOL.
    {
        static const char kMagic[] = "AC3Db\n";
        const size_t magicLen = sizeof(kMagic) - 1; // exclude trailing NUL

        // Note: we intentionally do NOT append a trailing newline or NUL into
        // the logical length passed to the API; the fuzzer owns the tail bytes
        // and we want the buffer to end mid-token to exercise the unbounded scan.
        size_t total = magicLen + size;
        char *buf = (char *)malloc(total);
        if (buf) {
            memcpy(buf, kMagic, magicLen);
            memcpy(buf + magicLen, data, size);

            Importer importer;
            // hint "ac" forces the AC3D importer branch.
            importer.ReadFileFromMemory(buf, total,
                aiProcessPreset_TargetRealtime_Quality, "ac");

            free(buf);
        }
    }

    return 0;
}
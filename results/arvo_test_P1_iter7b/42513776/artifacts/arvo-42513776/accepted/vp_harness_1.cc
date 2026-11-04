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

// H2: drive the raw fuzz bytes into MD5Importer::LoadMD5AnimFile by passing
// the "md5anim" hint to ReadFileFromMemory. This routes InternReadFile to the
// anim loader, which constructs the same MD5Parser over the raw in-memory
// buffer and calls ParseHeader -> SkipSpacesAndLineEnd with no bufferEnd
// guard. A file that begins with a valid "MD5Version 10" token but ends
// mid-token (no trailing newline) overruns the heap buffer exactly as the
// PoC does, but through the anim entry point rather than the mesh one.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The PoC-shaped seed starts "MD5Version 10..." without a trailing
    // newline. We prepend the fixed header token that routes the parser past
    // the TokenMatch/version checks and into the unbounded line scan, then
    // splice the fuzz bytes in as the remainder of the version/comment line.
    //
    // We do NOT NUL-terminate or append a newline: the whole point is to let
    // the scanner run off the end of the heap allocation. MemoryIOSystem sizes
    // its buffer exactly to the length we pass, so ASan guards the end.

    static const char kHeader[] = "MD5Version 10 ";
    const size_t headerLen = sizeof(kHeader) - 1; // no NUL

    // Build the raw file image: fixed header prefix + raw fuzz payload.
    // Keep the full fuzz range intact so mutations can shape the token/line
    // boundaries freely (short files, files ending mid-token, etc.).
    const size_t total = headerLen + size;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (!buf) {
        return 0;
    }
    memcpy(buf, kHeader, headerLen);
    if (size) {
        memcpy(buf + headerLen, data, size);
    }

    {
        Importer importer;
        // Hint "md5anim" dispatches InternReadFile -> LoadMD5AnimFile.
        const aiScene *sc = importer.ReadFileFromMemory(
            buf, total, aiProcessPreset_TargetRealtime_Quality, "md5anim");
        (void)sc;
    }

    free(buf);
    return 0;
}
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

// Sibling-bug probe for the MD5 header over-read:
//   ParseHeader() / SkipSpacesAndLineEnd() walk past the end of the
//   fileSize-sized buffer allocated by LoadFileIntoMemory() because the
//   parser assumes the content is terminated. The generic fuzz target does
//   not force the MD5 code path; here we drive the raw bytes straight into
//   the MD5 mesh importer via the "md5mesh" hint so that LoadMD5MeshFile()
//   is selected and MD5Parser is constructed directly over our buffer.
//
// Exploring around the anchor: we vary the hint among the several MD5
// sub-formats (md5mesh / md5anim / md5camera) so the fuzzer can reach the
// same ParseHeader/SkipSpaces-style scanning in the sibling loaders, which
// share the same unterminated-buffer assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Carve a one-byte selector to pick which MD5 entry point to exercise,
    // then treat the remainder as the file payload. The PoC (which starts
    // with "MD5Version 10...") stays meaningful because the remainder is
    // passed through verbatim to the same ReadFileFromMemory API the
    // reference harness uses; mutations of selector + payload open the
    // sibling md5anim / md5camera routes.
    const uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadSize = size - 1;

    // Also allow the whole input (including the first byte) to be used as the
    // payload for the primary md5mesh path, so the raw PoC bytes remain a
    // valid trigger regardless of carving.
    const char *hint;
    switch (selector % 4u) {
        case 0:  hint = "md5mesh";   break;
        case 1:  hint = "md5anim";   break;
        case 2:  hint = "md5camera"; break;
        default: hint = "md5mesh";
                 // use the full input for the canonical path
                 payload = data;
                 payloadSize = size;
                 break;
    }

    if (payloadSize == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    {
        Importer importer;
        // Same bytes-to-API mapping as the reference harness, but with an
        // explicit MD5 hint so the vulnerable MD5Parser is reached.
        const aiScene *sc = importer.ReadFileFromMemory(
            payload, payloadSize,
            aiProcessPreset_TargetRealtime_Quality, hint);
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}
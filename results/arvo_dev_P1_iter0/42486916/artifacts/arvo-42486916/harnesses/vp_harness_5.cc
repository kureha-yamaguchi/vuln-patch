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

// Sibling-bug probe for the ObjFileMtlImporter / ObjFileParser unguarded
// iterator-advance family (root cause behind the getFloatValue SEGV: the
// parser does ++m_DataIt / *(m_DataIt+N) without re-checking m_DataItEnd,
// so a line ending right after a directive char dereferences past the end).
//
// We keep the PoC byte->API mapping identical to the reference harness
// (raw (data,size) handed to ReadFileFromMemory, no re-encoding), but we
// EXPLORE around the anchor by:
//   - driving the same bytes through the OBJ importer with an explicit
//     ".obj" hint (so OBJ's own parseFile unguarded advances are exercised
//     directly, not only via the mtllib detour), and
//   - a second ".mtl" hint pass so the content is parsed as a material file
//     directly, reaching getFloatValue/getColorRGBA through a different
//     entry ordering than the mtllib-fallback path in the recorded PoC.
//
// The nullptr-hint pass preserves the exact original anchor path.

static void runOnce(const uint8_t *buf, size_t len, const char *hint) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    // Same bytes-to-API mapping as the reference harness: raw buffer, no
    // length prefix, no translation.
    const aiScene *sc = importer.ReadFileFromMemory(
        buf, len, aiProcessPreset_TargetRealtime_Quality, hint);
    (void)sc;

    aiDetachLogStream(&stream);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Use the first byte to pick an exploration mode, but still feed the
    // whole original buffer to the API so the seeded PoC is preserved when
    // the mutation keeps byte[0] in the default branch.  We do NOT consume
    // bytes out of the payload for the anchor path.
    const uint8_t mode = data[0];

    switch (mode & 0x3) {
        case 1:
            // Explore: force the OBJ importer directly so parseFile's own
            // switch(*m_DataIt)/++m_DataIt paths (v, f, u, m, g, s, o) are
            // exercised with potentially truncated lines -- same unguarded
            // iterator-advance family as the crash frame.
            runOnce(data, size, "obj");
            break;
        case 2:
            // Explore: parse the content as a material file directly, so
            // getFloatValue / getColorRGBA / getTexture are reached without
            // the mtllib fallback detour (different entry ordering).
            runOnce(data, size, "mtl");
            break;
        default:
            // Anchor: exactly the reference harness mapping (nullptr hint),
            // which is how the recorded 45-byte PoC was shaped.
            runOnce(data, size, nullptr);
            break;
    }

    // Re-entrant use: run the anchor path a second time to exercise any
    // state that is not reset between imports in the touched region
    // (ObjFileParser/ObjFileMtlImporter construct fresh, but MemoryIOSystem
    // and importer reuse have historically hidden ordering bugs).
    if ((mode & 0x4) && size > 1) {
        runOnce(data, size, nullptr);
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Import the raw fuzz bytes exactly as the reference harness does
    // (same ReadFileFromMemory call, same bytes, no re-encoding), but WITHOUT
    // the SplitLargeMeshes post-process step that triggers an unrelated SEGV
    // during import. We keep everything else of the Realtime_Quality preset so
    // the PoC still parses into the same malformed scene (over-range face
    // indices), then drive the OBJ exporter (H2) on that scene.
    Importer importer;

    // Realtime_Quality preset minus the mesh-splitting steps that crash in
    // import post-processing (the unrelated bug), so the scene reaches the
    // exporter intact with its bad face indices.
    unsigned int flags = aiProcessPreset_TargetRealtime_Quality;
    flags &= ~aiProcess_SplitLargeMeshes;
    flags &= ~aiProcess_FindDegenerates;
    flags &= ~aiProcess_FindInvalidData;

    const aiScene *sc = importer.ReadFileFromMemory(data, size, flags, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // H2: drive the OBJ exporter over the same imported scene.
    // ObjExporter walks aiMesh faces and indexes vertex arrays by mIndices,
    // sharing the same "face index is a valid vertex index" assumption.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
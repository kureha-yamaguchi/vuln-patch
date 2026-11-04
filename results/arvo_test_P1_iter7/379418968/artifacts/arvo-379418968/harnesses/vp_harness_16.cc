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
    // (same bytes-to-API mapping, no prefix consumed, no re-encoding),
    // but WITHOUT the TargetRealtime_Quality post-processing preset.
    //
    // Rationale: the quality preset runs SplitLargeMeshes during import,
    // which has an unrelated SEGV that fires before any exporter runs and
    // which also mutates/validates the mesh. We want the malformed scene
    // (faces whose mIndices reference vertices beyond mNumVertices) to
    // survive intact and be handed to the OBJ exporter so WriteObjects's
    // sibling assumption in ObjExporter can be probed.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        0 /* no post-processing: keep the raw, possibly-malformed scene */,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Drive the OBJ exporter (H2: Assimp::ExportSceneObj), which walks the
    // same aiMesh faces and indexes vertex arrays through aiFace.mIndices.
    // ExportToBlob uses an in-memory IOSystem, so no temp files.
    {
        Exporter exporter;
        exporter.ExportToBlob(sc, "obj");
    }

    return 0;
}
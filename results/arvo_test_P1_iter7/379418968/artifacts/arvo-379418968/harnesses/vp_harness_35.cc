#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // feed (data, size) straight to ReadFileFromMemory with the same flags
    // and the same null format hint, so the recorded PoC still parses into
    // the same malformed LWO scene (faces referencing out-of-range vertex
    // indices).
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Diverge from the reference harness: instead of exporting to "fbx",
    // drive the SAME parsed scene through the OBJ exporter (H2:
    // Assimp::ExportSceneObj). ObjExporter walks the same aiMesh faces and
    // indexes vertex arrays by aiFace::mIndices, making the same
    // "face index is a valid vertex index" assumption that WriteObjects does.
    //
    // We do NOT clamp or sanitize any of the controlling fields
    // (mFaces[*].mIndices, mNumVertices, mNumIndices); the imported scene is
    // handed to the exporter verbatim so the over-range indices reach the
    // unchecked site.
    Exporter exporter;
    try {
        exporter.ExportToBlob(sc, "obj");
    } catch (...) {
        // DeadlyExportError and friends are normal control flow for malformed
        // scenes; swallow them so only genuine memory-safety faults surface.
    }

    return 0;
}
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

    // Keep the reference harness's byte-to-API mapping for the PoC exactly:
    // feed (data, size) verbatim to ReadFileFromMemory.
    //
    // Differences from the reference harness, chosen deliberately:
    //  - Use post-processing flag 0 instead of aiProcessPreset_TargetRealtime_Quality.
    //    The malformed scene (faces whose mIndices entries exceed mNumVertices)
    //    is produced by the LWO *importer* itself, not by post-processing, so the
    //    over-range indices survive with no post-process steps. Dropping the preset
    //    avoids the unrelated SplitLargeMeshes / post-process SEGVs that are a
    //    different subsystem than the exporter root cause under study.
    //  - Export to "obj" (ObjExporter) rather than "fbx", to drive the sibling
    //    site Assimp::ExportSceneObj -> ObjExporter which walks the same aiMesh
    //    faces and indexes vertex arrays by mIndices.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, size, 0, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Guard against obviously degenerate scenes that have nothing to export,
    // but do NOT clamp or sanitize the controlling fields (face indices /
    // vertex counts) — those must reach the exporter unmodified so the sibling
    // site sees the assumption-violating values.
    if (sc->mNumMeshes == 0) {
        return 0;
    }

    Exporter exporter;

    // H2: OBJ export path. ObjExporter indexes vertex data via aiFace.mIndices
    // with the same "face index is a valid vertex index" trust assumption as
    // FBXExporter::WriteObjects.
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
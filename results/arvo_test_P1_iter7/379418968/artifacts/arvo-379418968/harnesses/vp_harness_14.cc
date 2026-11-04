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

    // Import the raw bytes exactly as the reference harness does:
    // ReadFileFromMemory(data, size, ...). We must NOT change this mapping,
    // otherwise the recorded PoC stops reproducing.
    //
    // However, the reference harness used aiProcessPreset_TargetRealtime_Quality,
    // which drives the SplitLargeMeshes post-process step whose unrelated SEGV
    // fires during import (before any exporter runs). To steer away from that
    // import-side defect while keeping the exact same byte stream, we import
    // with NO post-processing flags. The malformed LWO scene (with over-range
    // face indices) is still produced; we then drive it into the exporters,
    // which trust those indices.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, size, 0u, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Need actual geometry for the exporter index-trust assumption to bite.
    if (sc->mNumMeshes == 0 || sc->mMeshes == nullptr) {
        return 0;
    }

    // H2: drive the same imported scene through the OBJ exporter.
    // ObjExporter walks aiMesh faces and indexes vertex arrays by mIndices,
    // making the same "face index is a valid vertex index" assumption as
    // FBXExporter::WriteObjects. Export to an in-memory blob.
    Exporter exporter;
    try {
        exporter.ExportToBlob(sc, "obj");
    } catch (...) {
        // library-thrown DeadlyExportError etc. are expected on malformed data
    }

    return 0;
}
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

    // Import the raw bytes exactly as the reference harness feeds them:
    // (data, size, <flags>, nullptr) through ReadFileFromMemory.
    //
    // The reference harness used aiProcessPreset_TargetRealtime_Quality, but
    // that post-processing preset triggers an unrelated SplitLargeMeshes SEGV
    // during import (before any exporter runs). We import with no post-process
    // flags so the malformed scene survives unaltered to the exporter, where
    // THIS harness probes the OBJ export path (sibling hypothesis H2):
    // ObjExporter walks aiFace.mIndices and indexes vertex arrays, making the
    // same "face index is in range" assumption as FBXExporter::WriteObjects.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, size, 0u, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Only meshes with faces exercise the unchecked index path.
    if (sc->mNumMeshes == 0 || sc->mMeshes == nullptr) {
        return 0;
    }

    // Drive the imported scene into the OBJ exporter (H2). ExportToBlob uses an
    // in-memory IOSystem, so no temp files. The OBJ exporter iterates mesh
    // faces and references vertex data by mIndices; an over-range face index
    // overflows here the same way it does in the FBX exporter.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    // Explore additional sibling export paths on the same malformed scene,
    // letting the fuzzer's mutations reach each exporter's face-index loop.
    exporter.ExportToBlob(sc, "objnomtl");

    return 0;
}
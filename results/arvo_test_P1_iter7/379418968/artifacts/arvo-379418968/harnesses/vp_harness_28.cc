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

// H2: drive the SAME imported scene (over-range aiFace.mIndices) into the OBJ
// exporter instead of the FBX exporter. The OBJ exporter (Assimp::ExportSceneObj
// -> ObjExporter) walks the same aiMesh faces and indexes vertex arrays by
// mIndices, making the same "face index is a valid vertex index" assumption that
// FBXExporter::WriteObjects makes. We keep the reference harness's exact
// byte->API mapping for the import so the recorded PoC remains a valid seed,
// then export to OBJ (in-memory) as the sibling route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    // Keep the import call identical to the reference harness so the PoC bytes
    // produce the exact same malformed scene. Do NOT change the flags or the
    // byte mapping: (data, dataSize) go straight to ReadFileFromMemory.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, dataSize, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Guard the node-null / empty-scene shapes that trip the UNRELATED import
    // post-processing crash (SplitLargeMeshesProcess_Triangle::UpdateNode) and
    // that also leave nothing meaningful for the exporter to walk. This keeps
    // crashes attributable to the exporter's unchecked face-index read.
    if (sc->mRootNode == nullptr) {
        return 0;
    }
    if (sc->mNumMeshes == 0 || sc->mMeshes == nullptr) {
        return 0;
    }

    bool hasFaces = false;
    for (unsigned int mi = 0; mi < sc->mNumMeshes; ++mi) {
        const aiMesh *m = sc->mMeshes[mi];
        if (m == nullptr) {
            continue;
        }
        if (m->mNumFaces > 0 && m->mFaces != nullptr) {
            hasFaces = true;
            break;
        }
    }
    if (!hasFaces) {
        return 0;
    }

    // Sibling route (H2): OBJ export of the same scene. ObjExporter indexes the
    // mesh vertex arrays through aiFace.mIndices without validating that those
    // indices are < mNumVertices, exactly the assumption that overflows in
    // FBXExporter::WriteObjects. Export in-memory (blob) to stay fast and avoid
    // temp files; the library owns the returned blob.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
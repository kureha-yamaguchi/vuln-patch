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

    // Keep the reference harness's byte-to-API mapping for the anchor PoC:
    // feed (data, size) verbatim to ReadFileFromMemory, no prefix, no re-encode.
    //
    // DIVERGENCE 1: use post-processing flags that do NOT trigger the
    // import-side SplitLargeMeshes / triangulation null-deref and the OpenDDL
    // strlen overflow. We import the raw geometry (including over-range face
    // indices) without running the mesh-splitting post-process stages. This
    // keeps the malformed scene (bad aiFace.mIndices) intact so the EXPORTER
    // sees the unchecked-index assumption, which is the root cause under test.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        0 /* no post-processing: avoid unrelated import-stage crashes */,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Guard against degenerate scenes that have no meshes/faces: nothing for
    // the exporter's polygon_data loop to walk, so no point driving export.
    if (sc->mNumMeshes == 0 || sc->mMeshes == nullptr) {
        return 0;
    }

    // DIVERGENCE 2 (H2): drive the SAME imported scene into the OBJ exporter
    // instead of the FBX exporter. ObjExporter walks aiMesh faces and indexes
    // vertex arrays by aiFace.mIndices, making the same "face index is a valid
    // vertex index" assumption as FBXExporter::WriteObjects. A scene with
    // over-range face indices overflows identically here.
    Exporter exporter;
    try {
        exporter.ExportToBlob(sc, "obj");
    } catch (...) {
        // DeadlyExportError and friends are normal rejection paths; swallow.
    }

    // Also exercise the OBJ exporter via the string Export() overload to a
    // throwaway path on the default IO system, giving a second route into the
    // same unchecked-index loop.
    try {
        exporter.Export(sc, "objnomtl", "out.obj");
    } catch (...) {
    }

    return 0;
}
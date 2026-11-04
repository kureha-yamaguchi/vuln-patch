#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping for the PoC exactly:
    // feed (data, size) straight into ReadFileFromMemory with no prefix / no carve.
    //
    // Divergence from the reference harness:
    //   * import with NO post-processing (flags = 0) so we never drive the
    //     import-side SplitLargeMeshes / triangulate / OpenDDL paths that crash
    //     for unrelated reasons; this preserves the raw, malformed scene
    //     (over-range aiFace.mIndices) that the exporter then trusts.
    //   * export to "obj" (H2: Assimp::ExportSceneObj) instead of "fbx",
    //     driving the same unchecked "face index is a valid vertex index"
    //     assumption through a sibling exporter.

    if (size == 0) {
        return 0;
    }

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        0 /* no post-processing: avoid unrelated import-stage crashes */,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Only exercise the exporter when there is mesh geometry to walk;
    // the sibling overflow lives in the face/vertex-index loop.
    if (sc->mNumMeshes == 0 || sc->mMeshes == nullptr) {
        return 0;
    }

    Exporter exporter;

    // H2: OBJ export mode, same imported scene. ObjExporter walks the same
    // aiMesh faces and indexes vertex arrays by mIndices.
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
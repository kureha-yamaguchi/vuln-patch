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

    // Import the raw PoC bytes exactly as the reference harness feeds them:
    // same buffer (data, size), no length prefix, no re-encoding.
    //
    // Divergence from the reference harness: we import with NO post-processing
    // flags (0) instead of aiProcessPreset_TargetRealtime_Quality.
    //   * This deliberately avoids aiProcess_SplitLargeMeshes (an unrelated
    //     null-deref SEGV in UpdateNode) and other heavy post steps, so any
    //     crash comes from the exporter region we are probing, not from
    //     import post-processing on the way in.
    //   * Crucially, with no post-processing the imported aiMesh keeps its raw
    //     face index references verbatim. The LWO importer output can then
    //     contain aiFace.mIndices entries that are out of range for the
    //     per-mesh vertex array -- exactly the malformed scene the root cause
    //     needs: WriteObjects / ObjExporter trust mIndices to be valid vertex
    //     indices.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        0 /* no post-processing: keep raw face indices, skip SplitLargeMeshes */,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // There is nothing to export (and nothing to overflow) without meshes.
    if (sc->mNumMeshes == 0 || sc->mMeshes == nullptr) {
        return 0;
    }

    // H2: drive the SAME malformed, imported scene through the OBJ exporter.
    //
    // Assimp::ExportSceneObj -> ObjExporter walks the same aiMesh faces and
    // indexes the vertex arrays by aiFace.mIndices, making the identical
    // "every mIndices entry is a valid vertex index" assumption as
    // FBXExporter::WriteObjects. A scene whose faces reference vertices beyond
    // mNumVertices overflows here too -- a sibling fix site untouched by the
    // FBX fix.
    //
    // Export to a blob (in-memory IOSystem managed by the Exporter), so no
    // temp files and nothing the library still owns gets freed by us.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
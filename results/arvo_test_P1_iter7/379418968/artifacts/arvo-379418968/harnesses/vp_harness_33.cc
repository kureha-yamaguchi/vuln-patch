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

    // Keep the reference harness's byte-to-API mapping EXACTLY: raw (data, size)
    // handed to ReadFileFromMemory with no length prefix / re-encoding.
    // Use a minimal post-processing flag set to steer away from the unrelated
    // SplitLargeMeshes / post-process import crashes while still producing a
    // scene with meshes+faces that the exporter will walk.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        0 /* no post-processing: avoids SplitLargeMeshes/triangulate crashes */,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Require an actual mesh so the OBJ exporter walks faces/indices.
    if (sc->mNumMeshes == 0 || sc->mMeshes == nullptr) {
        return 0;
    }

    // H2: drive the SAME parsed (possibly malformed) scene into the OBJ
    // exporter.  ObjExporter walks aiMesh faces and indexes vertex arrays by
    // f.mIndices[*] with the same "face index is a valid vertex index"
    // assumption as FBXExporter::WriteObjects -- a sibling site untouched by
    // the fix.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
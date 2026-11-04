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

    // Import the raw fuzz bytes exactly as the reference harness does, so the
    // recorded PoC still feeds the importer verbatim. We avoid the aggressive
    // "TargetRealtime_Quality" preset (which drives SplitLargeMeshes and an
    // unrelated null-deref) and use a lighter post-processing set that still
    // yields a mesh/face scene suitable for the OBJ exporter.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcess_Triangulate | aiProcess_JoinIdenticalVertices,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // H2: drive the imported scene through the OBJ exporter (ExportSceneObj),
    // which walks the same aiMesh faces and indexes vertex arrays by
    // f.mIndices[*] with the same "face index is a valid vertex index"
    // assumption as FBXExporter::WriteObjects. Over-range face indices in the
    // imported scene overflow here identically.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
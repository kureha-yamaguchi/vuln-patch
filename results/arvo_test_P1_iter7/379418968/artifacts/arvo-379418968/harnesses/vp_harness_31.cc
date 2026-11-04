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
    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // feed (data, size) straight into ReadFileFromMemory with the same
    // post-processing preset that shaped the recorded PoC.  This is what
    // produces the same malformed scene (faces whose mIndices reference
    // vertices beyond mNumVertices).
    if (size == 0) {
        return 0;
    }

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // EXPLORE (H2): drive the SAME imported scene through the OBJ exporter
    // instead of the FBX exporter.  ObjExporter walks the same aiMesh faces
    // and indexes vertex arrays by aiFace::mIndices, making the identical
    // "face index is a valid vertex index" assumption that WriteObjects
    // makes.  A scene with over-range face indices overflows here too.
    //
    // We do NOT clamp or sanitise any mesh field: the fuzzer owns the import
    // bytes and therefore owns mNumVertices / mFaces / mIndices.
    Exporter exporter;

    // Primary route for this harness: OBJ export mode.
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
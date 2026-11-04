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

    // Keep the EXACT byte-to-API mapping of the reference harness so the
    // recorded PoC (an LWO file) still imports into the same malformed scene
    // whose faces reference out-of-range vertex indices.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // EXPLORE: H2 - drive the same parsed scene into the OBJ exporter.
    // ObjExporter walks the same aiMesh faces and indexes vertex arrays by
    // aiFace.mIndices, making the identical 'face index is valid' assumption
    // as FBXExporter::WriteObjects. ExportToBlob uses an in-memory IOSystem.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
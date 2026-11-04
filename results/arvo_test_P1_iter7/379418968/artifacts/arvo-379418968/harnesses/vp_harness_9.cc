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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    // Match the reference harness's byte-to-API mapping EXACTLY so the
    // recorded PoC still produces the same malformed scene (an aiMesh whose
    // aiFace.mIndices entries reference vertices beyond mNumVertices).
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, dataSize,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // EXPLORE (H2): drive the very same imported scene through the OBJ
    // exporter instead of the FBX exporter. ObjExporter walks the same
    // aiMesh faces and indexes vertex arrays by aiFace.mIndices with the
    // same "face index is a valid vertex index" trust assumption that
    // FBXExporter::WriteObjects makes. If any face index is out of range,
    // the OBJ export path overflows identically.
    //
    // ExportToBlob writes to an in-memory IOSystem, so this is fast and
    // leaves no temp files; the library owns and frees the blob.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
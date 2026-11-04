#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    // Mirror the reference harness exactly for the byte-to-API mapping so the
    // recorded PoC remains a valid seed. The PoC bytes go into ReadFileFromMemory
    // verbatim, with the same postprocessing preset and no format hint.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, dataSize,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // EXPLORE: drive the same imported scene (which may carry over-range
    // aiFace.mIndices entries relative to aiMesh::mNumVertices) into the OBJ
    // exporter (H2: Assimp::ExportSceneObj). The OBJ exporter walks the same
    // mesh faces and indexes vertex arrays by mIndices, making the identical
    // "face index is a valid vertex index" assumption that WriteObjects makes.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
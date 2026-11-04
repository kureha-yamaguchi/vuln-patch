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

    // Keep the reference harness's exact byte-to-API mapping for the PoC:
    // import the raw bytes with the same post-processing preset so the
    // malformed LWO scene (faces referencing out-of-range vertex indices)
    // is produced identically.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // H2: drive the SAME imported scene (with over-range face indices)
    // into the OBJ exporter instead of FBX. ObjExporter walks the same
    // aiMesh faces and indexes vertex arrays by mIndices, making the same
    // "face index is a valid vertex index" assumption as FBXExporter::WriteObjects.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
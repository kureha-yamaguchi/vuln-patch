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

    // Keep the reference harness's byte-to-API mapping exactly: feed the raw
    // (data,size) to ReadFileFromMemory with the same post-processing preset,
    // and let it auto-detect the format (nullptr hint). This reproduces the
    // same imported scene the PoC produced (LWO -> aiScene with over-range
    // face indices).
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // H2: drive the SAME imported scene (with its over-range face indices)
    // through the OBJ exporter instead of the FBX exporter. ExportSceneObj /
    // ObjExporter walks the same aiMesh faces and indexes vertex arrays by
    // aiFace::mIndices, making the identical "face index is a valid vertex
    // index" assumption. Same root cause, different, untouched exporter.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
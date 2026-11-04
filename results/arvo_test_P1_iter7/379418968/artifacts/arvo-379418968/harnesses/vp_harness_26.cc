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

// H2: drive the malformed imported scene (over-range aiFace.mIndices) into
// Assimp::ExportSceneObj, which walks the same mesh faces and indexes vertex
// arrays by mIndices with the same "face index is valid" assumption.
//
// We keep the reference harness's byte-to-API mapping EXACTLY so the recorded
// PoC still imports into the same malformed scene: ReadFileFromMemory(data,size,
// aiProcessPreset_TargetRealtime_Quality, nullptr). We then diverge by
// exporting to the "obj" format instead of "fbx".

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Keep import identical to the reference harness: same flags, same mapping.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Explore the sibling exporter: OBJ export mode on the same scene.
    // ExportToBlob uses an in-memory IOSystem (no temp files).
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
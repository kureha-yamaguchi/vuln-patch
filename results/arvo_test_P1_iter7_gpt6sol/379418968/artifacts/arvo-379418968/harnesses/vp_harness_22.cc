#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    // Preserve the PoC's raw input-to-scene mapping. SplitLargeMeshes is
    // excluded because its import-time crash is unrelated to FBX export.
    const unsigned int importFlags =
            aiProcessPreset_TargetRealtime_Quality &
            ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes);

    Assimp::Importer importer;
    const aiScene *scene =
            importer.ReadFileFromMemory(data, size, importFlags, nullptr);
    if (!scene) {
        return 0;
    }

    // Let the input control a complete face-index value. Do not replace an
    // already-invalid index: the recorded PoC must retain its original
    // malformed face reference.
    uint32_t index = 0;
    for (size_t i = 0; i < 4; ++i) {
        index |= uint32_t(data[size - 4 + i]) << (8 * i);
    }

    aiScene *mutableScene = const_cast<aiScene *>(scene);
    if (mutableScene->mMeshes) {
        for (unsigned int mi = 0; mi < mutableScene->mNumMeshes; ++mi) {
            aiMesh *mesh = mutableScene->mMeshes[mi];
            if (!mesh || !mesh->mFaces) {
                continue;
            }
            bool selected = false;
            for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
                aiFace &face = mesh->mFaces[fi];
                if (!face.mIndices || !face.mNumIndices) {
                    continue;
                }
                unsigned int &vertex = face.mIndices[face.mNumIndices - 1];
                if (vertex < mesh->mNumVertices) {
                    vertex = index;
                }
                selected = true;
                break;
            }
            if (selected) {
                break;
            }
        }
    }

    // ASCII FBX takes ExportAscii -> WriteAllNodes -> WriteObjects, rather
    // than the recorded PoC's binary-export route.
    Assimp::Exporter exporter;
    exporter.ExportToBlob(scene, "fbxa");
    return 0;
}
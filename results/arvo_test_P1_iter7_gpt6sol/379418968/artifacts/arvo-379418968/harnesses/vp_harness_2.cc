#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    Assimp::Importer importer;

    // Keep the PoC's unmodified bytes-to-import mapping, but do not run the
    // unrelated SplitLargeMeshes stage.
    const unsigned int importFlags =
        aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes;
    const aiScene *scene =
        importer.ReadFileFromMemory(data, size, importFlags, nullptr);
    if (scene == nullptr) {
        return 0;
    }

    // Preserve an already-invalid face index from the imported PoC. Otherwise,
    // let four fuzz bytes control one face reference without restricting its
    // range to the mesh's vertex count.
    if (size >= 4) {
        const size_t offset = size - 4;
        const uint32_t candidate =
            uint32_t(data[offset]) |
            (uint32_t(data[offset + 1]) << 8) |
            (uint32_t(data[offset + 2]) << 16) |
            (uint32_t(data[offset + 3]) << 24);

        aiScene *mutableScene = const_cast<aiScene *>(scene);
        if (mutableScene->mMeshes != nullptr) {
            for (unsigned int mi = 0; mi < mutableScene->mNumMeshes; ++mi) {
                aiMesh *mesh = mutableScene->mMeshes[mi];
                if (mesh == nullptr || mesh->mVertices == nullptr ||
                    mesh->mNumVertices == 0 || mesh->mFaces == nullptr) {
                    continue;
                }

                bool hasInvalidIndex = false;
                for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
                    const aiFace &face = mesh->mFaces[fi];
                    if (face.mIndices == nullptr) {
                        continue;
                    }
                    for (unsigned int vi = 0; vi < face.mNumIndices; ++vi) {
                        if (face.mIndices[vi] >= mesh->mNumVertices) {
                            hasInvalidIndex = true;
                            break;
                        }
                    }
                    if (hasInvalidIndex) {
                        break;
                    }
                }

                if (!hasInvalidIndex) {
                    for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
                        aiFace &face = mesh->mFaces[fi];
                        if (face.mNumIndices != 0 && face.mIndices != nullptr) {
                            face.mIndices[0] = candidate;
                            break;
                        }
                    }
                }
                break;
            }
        }
    }

    Assimp::ExportProperties properties;
    properties.SetPropertyBool("bJoinIdenticalVertices", false);

    Assimp::Exporter exporter;
    exporter.ExportToBlob(scene, "fbx", 0, &properties);
    return 0;
}
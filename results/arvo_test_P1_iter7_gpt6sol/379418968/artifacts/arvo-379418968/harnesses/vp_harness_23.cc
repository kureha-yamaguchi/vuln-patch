#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6 || size > (1u << 18)) {
        return 0;
    }

    // Preserve the PoC's bytes-to-import mapping. Exclude only the import
    // post-processing stage responsible for the unrelated UpdateNode crash.
    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes,
        nullptr);
    if (!scene) {
        return 0;
    }

    // Keep an already-invalid PoC face unchanged. For other imported scenes,
    // use fuzz bytes as an unrestricted face index to probe the same invariant.
    bool hasInvalidIndex = false;
    aiFace *candidate = nullptr;

    if (scene->mMeshes) {
        for (unsigned int mi = 0; mi < scene->mNumMeshes; ++mi) {
            aiMesh *mesh = scene->mMeshes[mi];
            if (!mesh || !mesh->mFaces || !mesh->mVertices) {
                continue;
            }

            for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
                aiFace &face = mesh->mFaces[fi];
                if (!face.mIndices || !face.mNumIndices) {
                    continue;
                }

                if (!candidate && mesh->mNumVertices) {
                    candidate = &face;
                }
                for (unsigned int vi = 0; vi < face.mNumIndices; ++vi) {
                    if (face.mIndices[vi] >= mesh->mNumVertices) {
                        hasInvalidIndex = true;
                    }
                }
            }
        }
    }

    if (!hasInvalidIndex && candidate) {
        const unsigned int index =
            uint32_t(data[size - 4]) |
            (uint32_t(data[size - 3]) << 8) |
            (uint32_t(data[size - 2]) << 16) |
            (uint32_t(data[size - 1]) << 24);
        candidate->mIndices[data[size - 5] % candidate->mNumIndices] = index;
    }

    Assimp::Exporter exporter;
    // ASCII FBX opens ExportAscii -> WriteAllNodes -> WriteObjects. Disable
    // export preprocessing so it cannot fail in IsMeshInVerboseFormat first.
    exporter.ExportToBlob(scene, "fbxa", 0);
    return 0;
}
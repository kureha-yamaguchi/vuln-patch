#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 131072) {
        return 0;
    }

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes,
        nullptr);
    if (!scene || !scene->mMeshes) {
        return 0;
    }

    // Keep the original bytes-to-import mapping. Use those same bytes to
    // exercise the face-index bound without changing mesh allocation sizes.
    const uint32_t index = uint32_t(data[0]) |
                           (uint32_t(data[1]) << 8) |
                           (uint32_t(data[2]) << 16) |
                           (uint32_t(data[3]) << 24);

    for (unsigned int mi = 0; mi < scene->mNumMeshes; ++mi) {
        aiMesh *mesh = scene->mMeshes[mi];
        if (!mesh || !mesh->mVertices || !mesh->mFaces ||
            mesh->mNumVertices == 0) {
            continue;
        }

        for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
            aiFace &face = mesh->mFaces[fi];
            if (face.mNumIndices && face.mIndices) {
                face.mIndices[face.mNumIndices - 1] = index;
                Assimp::Exporter exporter;
                exporter.ExportToBlob(scene, "fbxa", 0);
                return 0;
            }
        }
    }

    return 0;
}
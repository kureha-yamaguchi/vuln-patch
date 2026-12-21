#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep mutations in the PoC's input dialect rather than letting failed
    // format detection fall through to unrelated import parsers.
    static const uint8_t header[] = {
        'L', 'W', 'M', 'O', '\n', 'A', 'd', 'd',
        'C', 'a', 'L', 'W', 'M', 'O', '\n', '('
    };
    if (size < 25 || size > 8192 ||
        std::memcmp(data, header, sizeof(header)) != 0) {
        return 0;
    }

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes,
        nullptr);
    if (!scene) {
        return 0;
    }

    // The recorded input takes the unmodified scene through ASCII export.
    // Mutations can also supply an unrestricted face index directly.
    if (data[20] & 1) {
        const uint32_t index =
            uint32_t(data[21]) |
            (uint32_t(data[22]) << 8) |
            (uint32_t(data[23]) << 16) |
            (uint32_t(data[24]) << 24);

        if (scene->mNumMeshes && scene->mMeshes && scene->mMeshes[0]) {
            aiMesh *mesh = scene->mMeshes[0];
            if (mesh->mNumFaces && mesh->mFaces &&
                mesh->mFaces[0].mNumIndices && mesh->mFaces[0].mIndices) {
                aiFace &face = mesh->mFaces[0];
                face.mIndices[face.mNumIndices - 1] = index;
            }
        }
    }

    Assimp::Exporter exporter;
    exporter.ExportToBlob(scene, "fbxa");
    return 0;
}
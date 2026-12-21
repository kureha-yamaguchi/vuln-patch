#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 128 * 1024) {
        return 0;
    }

    // Keep the recorded input unchanged for import. Use its trailing bytes
    // to control a face index without disturbing the format-identifying bytes.
    const uint32_t candidate =
            uint32_t(data[size - 4]) |
            (uint32_t(data[size - 3]) << 8) |
            (uint32_t(data[size - 2]) << 16) |
            (uint32_t(data[size - 1]) << 24);

    static aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;
    // Preserve the reference import pipeline except for the unrelated
    // SplitLargeMeshes stage.
    const unsigned int flags =
            aiProcessPreset_TargetRealtime_Quality &
            ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes);
    const aiScene *scene =
            importer.ReadFileFromMemory(data, size, flags, nullptr);

    if (scene != nullptr && scene->mMeshes != nullptr) {
        for (unsigned int mi = 0; mi < scene->mNumMeshes; ++mi) {
            aiMesh *mesh = scene->mMeshes[mi];
            if (mesh == nullptr || mesh->mNumVertices == 0 ||
                mesh->mVertices == nullptr || mesh->mFaces == nullptr) {
                continue;
            }

            bool changed = false;
            for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
                aiFace &face = mesh->mFaces[fi];
                if (face.mNumIndices < 3 || face.mIndices == nullptr) {
                    continue;
                }

                // Preserve the full fuzzed range above the vertex bound;
                // turn values below it into the first invalid index.
                face.mIndices[0] = candidate < mesh->mNumVertices
                        ? mesh->mNumVertices
                        : candidate;
                changed = true;
                break;
            }

            if (changed) {
                Assimp::Exporter exporter;
                exporter.ExportToBlob(scene, "step");
                break;
            }
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}
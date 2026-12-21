#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 1024 * 1024) {
        return 0;
    }

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    if (scene == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Keep the PoC's input-to-import mapping intact. Use its trailing bytes
    // to exercise the full face-index range in the imported scene.
    const uint32_t index =
            uint32_t(data[size - 4]) |
            (uint32_t(data[size - 3]) << 8) |
            (uint32_t(data[size - 2]) << 16) |
            (uint32_t(data[size - 1]) << 24);

    bool assigned = false;
    for (unsigned int mi = 0; mi < scene->mNumMeshes && !assigned; ++mi) {
        aiMesh *mesh = scene->mMeshes[mi];
        if (mesh == nullptr || mesh->mFaces == nullptr) {
            continue;
        }
        for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
            aiFace &face = mesh->mFaces[fi];
            if (face.mNumIndices != 0 && face.mIndices != nullptr) {
                face.mIndices[0] = index;
                assigned = true;
                break;
            }
        }
    }

    Assimp::ExportProperties properties;
    properties.SetPropertyBool("bJoinIdenticalVertices", false);

    Assimp::Exporter exporter;
    exporter.ExportToBlob(scene, "fbx", 0, &properties);

    aiDetachLogStream(&stream);
    return 0;
}
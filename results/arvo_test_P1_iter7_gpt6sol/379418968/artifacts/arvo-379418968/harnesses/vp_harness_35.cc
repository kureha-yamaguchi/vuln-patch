#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep mutations in the recorded input's dialect and a small size range.
    // Pass the complete, unmodified buffer to the importer.
    if (size < 1280 || size > 1536 || std::memcmp(data, "LWMO", 4) != 0) {
        return 0;
    }

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    {
        Assimp::Importer importer;
        const aiScene *scene = importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

        if (scene != nullptr && scene->mMeshes != nullptr) {
            // Focus this export route on unskinned geometry. HasBones is a
            // separate mesh API path; the face indices remain input-controlled.
            bool unskinned = true;
            for (unsigned int i = 0; i < scene->mNumMeshes; ++i) {
                if (scene->mMeshes[i] == nullptr ||
                    scene->mMeshes[i]->HasBones()) {
                    unskinned = false;
                    break;
                }
            }

            if (unskinned) {
                Assimp::ExportProperties properties;
                properties.SetPropertyBool("bJoinIdenticalVertices", false);

                Assimp::Exporter exporter;
                exporter.ExportToBlob(scene, "fbx", 0, &properties);
            }
        }
    }

    // Obtain a fresh predefined stream on every invocation: detaching it
    // releases its callback, so it must never be cached and reattached.
    aiDetachLogStream(&stream);
    return 0;
}
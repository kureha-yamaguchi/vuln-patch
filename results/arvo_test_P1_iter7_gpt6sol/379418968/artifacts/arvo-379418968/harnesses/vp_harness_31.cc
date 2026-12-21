#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Obtain a fresh stream for each input: detaching it releases its callback.
    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;
    // Preserve the PoC's bytes-to-import mapping and other processing, but
    // avoid the unrelated SplitLargeMeshes crash during import.
    const unsigned int importFlags =
        aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes;
    const aiScene *scene =
        importer.ReadFileFromMemory(data, size, importFlags, nullptr);

    if (scene && scene->mMeshes && scene->mNumMeshes) {
        // Keep this route focused on ordinary mesh faces, rather than bone
        // export. HasBones is evaluated on the imported, fuzzed scene.
        bool exportable = true;
        for (unsigned int i = 0; i < scene->mNumMeshes; ++i) {
            if (!scene->mMeshes[i] || scene->mMeshes[i]->HasBones()) {
                exportable = false;
                break;
            }
        }

        if (exportable) {
            Assimp::ExportProperties properties;
            properties.SetPropertyBool("bJoinIdenticalVertices", false);

            Assimp::Exporter exporter;
            exporter.ExportToBlob(scene, "fbx", 0u, &properties);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}
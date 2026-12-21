#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep mutations in the PoC's input dialect, rather than sending them
    // through unrelated importers such as OpenGEX.
    if (size < 5 || size > 8192 ||
        data[0] != 'L' || data[1] != 'W' ||
        data[2] != 'M' || data[3] != 'O' || data[4] != '\n') {
        return 0;
    }

    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;
    // Preserve the reference harness's input buffer, length, and format
    // detection. Omit only the unrelated SplitLargeMeshes import stage.
    const unsigned int importFlags =
        aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes;
    const aiScene *scene =
        importer.ReadFileFromMemory(data, size, importFlags, nullptr);

    if (scene != nullptr) {
        bool focusedScene = scene->mNumMeshes != 0 && scene->mMeshes != nullptr;
        for (unsigned int i = 0; focusedScene && i < scene->mNumMeshes; ++i) {
            const aiMesh *mesh = scene->mMeshes[i];
            if (mesh == nullptr || mesh->mVertices == nullptr ||
                mesh->mFaces == nullptr || mesh->mNumVertices == 0 ||
                mesh->mNumFaces == 0 || mesh->GetNumUVChannels() > 2) {
                focusedScene = false;
            }
        }

        if (focusedScene) {
            Assimp::Exporter exporter;
            exporter.Export(scene, "fbx",
                            "/tmp/assimp_fbx_direct_fuzzer.fbx");
            std::remove("/tmp/assimp_fbx_direct_fuzzer.fbx");
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}
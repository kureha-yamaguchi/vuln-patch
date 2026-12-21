#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Retain the PoC's input dialect while excluding mutations that route
    // into unrelated importers, including OpenGEX.
    static const uint8_t prefix[] = {'L', 'W', 'M', 'O', '\n'};
    if (size < sizeof(prefix) || size > 65536 ||
        std::memcmp(data, prefix, sizeof(prefix)) != 0) {
        return 0;
    }

    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;
    const unsigned int importFlags =
        aiProcessPreset_TargetRealtime_Quality &
        ~(aiProcess_SplitLargeMeshes | aiProcess_JoinIdenticalVertices);

    const aiScene *scene =
        importer.ReadFileFromMemory(data, size, importFlags, nullptr);

    if (scene != nullptr && scene->mNumMeshes != 0) {
        Assimp::Exporter exporter;
        // No export post-processing: keep malformed face references out of
        // MakeVerboseFormat and test the direct-file FBX export path.
        exporter.Export(scene, "fbx", "/tmp/assimp-fbx-direct-fuzz.fbx",
                        0, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
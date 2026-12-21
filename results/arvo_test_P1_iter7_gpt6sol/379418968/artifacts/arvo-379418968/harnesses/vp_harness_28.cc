#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Obtain a fresh stream for this invocation: detaching frees its callback.
    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    {
        Assimp::Importer importer;
        const aiScene *scene = importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

        if (scene != nullptr) {
            Assimp::ExportProperties properties;
            properties.SetPropertyBool("bJoinIdenticalVertices", false);

            Assimp::Exporter exporter;
            exporter.ExportToBlob(scene, "fbx", 0, &properties);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}
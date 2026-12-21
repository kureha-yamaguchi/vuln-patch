#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Keep the PoC's bytes-to-import mapping unchanged. The stream is local:
    // detaching a predefined stream frees it, so it must not be reused.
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
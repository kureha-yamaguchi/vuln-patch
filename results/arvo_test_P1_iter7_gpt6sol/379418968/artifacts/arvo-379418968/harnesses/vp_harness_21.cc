#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (scene != nullptr) {
        Assimp::Exporter exporter;
        // Exercise the ASCII FBX path with the same scene-loading mapping
        // used by the original binary-FBX fuzz target.
        exporter.ExportToBlob(scene, "fbxa");
    }

    aiDetachLogStream(&stream);
    return 0;
}
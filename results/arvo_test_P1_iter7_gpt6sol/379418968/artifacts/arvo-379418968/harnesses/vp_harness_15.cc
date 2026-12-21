#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (scene != nullptr) {
        Assimp::Exporter exporter;
        // Use direct-file export, without another preprocessing pass, rather
        // than the reference harness's ExportToBlob route.
        exporter.Export(scene, "fbx", "/tmp/assimp-fuzzer-direct.fbx",
                        0, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
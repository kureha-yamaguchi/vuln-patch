#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

namespace {
struct ScopedLogStream {
    aiLogStream stream;

    ScopedLogStream()
        : stream(aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr)) {
        aiAttachLogStream(&stream);
    }

    ~ScopedLogStream() {
        aiDetachLogStream(&stream);
    }

    ScopedLogStream(const ScopedLogStream &) = delete;
    ScopedLogStream &operator=(const ScopedLogStream &) = delete;
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 16384) {
        return 0;
    }

    ScopedLogStream log;
    Assimp::Importer importer;

    // Preserve the reference harness's raw-buffer mapping and processing
    // stages, except the unrelated SplitLargeMeshes stage.
    const unsigned int processing =
        aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes;
    const aiScene *scene =
        importer.ReadFileFromMemory(data, size, processing, nullptr);
    if (scene == nullptr || scene->mNumMeshes == 0) {
        return 0;
    }

    // Keep this route focused on ordinary vertex/face geometry. Exercise
    // these scene queries before export and avoid unrelated skinned or
    // inconsistent vertex-color paths.
    for (unsigned int i = 0; i < scene->mNumMeshes; ++i) {
        const aiMesh *mesh = scene->mMeshes[i];
        if (mesh == nullptr) {
            return 0;
        }
        const bool has_colors = mesh->HasVertexColors(0);
        if (mesh->HasBones() || (has_colors && mesh->mNumVertices == 0)) {
            return 0;
        }
    }

    Assimp::ExportProperties properties;
    properties.SetPropertyBool("bJoinIdenticalVertices", false);

    Assimp::Exporter exporter;
    exporter.ExportToBlob(scene, "fbx", 0, &properties);
    return 0;
}
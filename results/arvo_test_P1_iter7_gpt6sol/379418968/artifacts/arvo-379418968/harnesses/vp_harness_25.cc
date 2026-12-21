#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

namespace {
struct Logging {
    aiLogStream stream;

    Logging()
        : stream(aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr)) {
        aiAttachLogStream(&stream);
    }

    ~Logging() {
        aiDetachLogStream(&stream);
    }
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static Logging logging;
    (void)logging;

    if (size < 4) {
        return 0;
    }

    Assimp::Importer importer;
    // Preserve the PoC's memory-input mapping. Omit only the import stage
    // whose SplitLargeMeshes crash is unrelated to FBX face remapping.
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes,
        nullptr);
    if (!scene) {
        return 0;
    }

    aiMesh *target = nullptr;
    if (scene->mMeshes) {
        for (unsigned int i = 0; i < scene->mNumMeshes; ++i) {
            aiMesh *mesh = scene->mMeshes[i];
            if (!mesh || !mesh->mNumVertices || !mesh->mVertices ||
                !mesh->mNumFaces || !mesh->mFaces) {
                continue;
            }
            // Prefer a color-bearing mesh to exercise that part of the
            // ASCII geometry writer when choosing a face for the second pass.
            if (!target || mesh->HasVertexColors(0)) {
                target = mesh;
            }
        }
    }

    Assimp::Exporter exporter;

    // ASCII FBX is the primary route. Disabling export preprocessing keeps
    // malformed face references intact for WriteObjects.
    exporter.ExportToBlob(scene, "fbxa", 0);

    if (target) {
        const unsigned int face_number =
            static_cast<unsigned int>(data[4 % size]) % target->mNumFaces;
        aiFace &face = target->mFaces[face_number];
        if (face.mNumIndices && face.mIndices) {
            const uint32_t index =
                uint32_t(data[0]) |
                (uint32_t(data[1]) << 8) |
                (uint32_t(data[2]) << 16) |
                (uint32_t(data[3]) << 24);

            // On builds that survive the original scene, exercise the same
            // ASCII route with an unrestricted fuzz-controlled face index.
            face.mIndices[face.mNumIndices - 1] = index;
            exporter.ExportToBlob(scene, "fbxa", 0);
        }
    }

    return 0;
}
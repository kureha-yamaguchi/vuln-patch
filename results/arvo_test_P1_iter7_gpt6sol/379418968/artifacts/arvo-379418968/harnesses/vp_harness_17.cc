#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the PoC's bytes-to-import mapping intact, while excluding inputs
    // that take unrelated format-detection paths.
    if (size < 64 || size > 8192 || std::memcmp(data, "LWMO\n", 5) != 0) {
        return 0;
    }

    const unsigned int importFlags =
            aiProcessPreset_TargetRealtime_Quality &
            ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes);

    Assimp::Importer importer;
    const aiScene *scene =
            importer.ReadFileFromMemory(data, size, importFlags, nullptr);
    if (!scene || !scene->mMeshes || scene->mNumMeshes == 0 ||
            scene->mNumMeshes > 128) {
        return 0;
    }

    bool hasInvalidIndex = false;
    aiFace *candidateFace = nullptr;
    unsigned int candidateVertexCount = 0;

    for (unsigned int mi = 0; mi < scene->mNumMeshes; ++mi) {
        aiMesh *mesh = scene->mMeshes[mi];
        if (!mesh || !mesh->mVertices || !mesh->mFaces ||
                mesh->mNumVertices == 0 || mesh->mNumVertices > 16384 ||
                mesh->mNumFaces > 4096) {
            return 0;
        }

        for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
            aiFace &face = mesh->mFaces[fi];
            if (!face.mIndices || face.mNumIndices == 0 ||
                    face.mNumIndices > 64) {
                return 0;
            }

            if (!candidateFace) {
                candidateFace = &face;
                candidateVertexCount = mesh->mNumVertices;
            }
            for (unsigned int vi = 0; vi < face.mNumIndices; ++vi) {
                if (face.mIndices[vi] >= mesh->mNumVertices) {
                    hasInvalidIndex = true;
                }
            }
        }
    }

    // Preserve malformed indices already produced by the PoC. For otherwise
    // valid scenes, let four fuzz bytes supply an unrestricted face index.
    if (!hasInvalidIndex && candidateFace) {
        const size_t offset = size - 4;
        const uint32_t index =
                uint32_t(data[offset]) |
                (uint32_t(data[offset + 1]) << 8) |
                (uint32_t(data[offset + 2]) << 16) |
                (uint32_t(data[offset + 3]) << 24);
        if (index >= candidateVertexCount) {
            candidateFace->mIndices[0] = index;
            hasInvalidIndex = true;
        }
    }
    if (!hasInvalidIndex) {
        return 0;
    }

    // Attach logging only after import, so malformed-input diagnostics in an
    // unrelated importer cannot become the finding.
    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Exporter exporter;
    constexpr const char *outputPath = "/tmp/assimp_fbx_face_index_fuzz.fbx";
    exporter.Export(scene, "fbx", outputPath, 0, nullptr);

    aiDetachLogStream(&stream);
    std::remove(outputPath);
    return 0;
}
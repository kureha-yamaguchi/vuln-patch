#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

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

struct SavedFace {
    aiFace *face;
    unsigned int indices[3];
};

struct RestoreFaces {
    std::vector<SavedFace> saved;

    ~RestoreFaces() {
        for (const SavedFace &entry : saved) {
            for (unsigned int i = 0; i < 3; ++i) {
                entry.face->mIndices[i] = entry.indices[i];
            }
        }
    }
};

uint32_t Read32(const uint8_t *p) {
    return uint32_t(p[0]) |
           (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static Logging logging;

    if (size < 6 || size > (1u << 17)) {
        return 0;
    }

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    if (scene == nullptr || scene->mMeshes == nullptr) {
        return 0;
    }

    RestoreFaces restore;
    for (unsigned int mi = 0; mi < scene->mNumMeshes; ++mi) {
        aiMesh *mesh = scene->mMeshes[mi];
        if (mesh == nullptr || mesh->mVertices == nullptr ||
            mesh->mNumVertices == 0 || mesh->mFaces == nullptr) {
            continue;
        }

        // Give each mesh one triangle whose first two references are valid.
        // The third reference is controlled by the raw fuzz bytes: the PoC
        // takes the near-boundary path, while mutations can select any 32-bit
        // index without restricting it to the vertex count.
        for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
            aiFace &face = mesh->mFaces[fi];
            if (face.mNumIndices != 3 || face.mIndices == nullptr) {
                continue;
            }

            restore.saved.push_back(SavedFace{
                &face,
                {face.mIndices[0], face.mIndices[1], face.mIndices[2]}
            });
            face.mIndices[0] = 0;
            face.mIndices[1] = mesh->mNumVertices > 1 ? 1u : 0u;
            face.mIndices[2] = (data[1] & 1)
                ? mesh->mNumVertices + unsigned(data[0])
                : Read32(data + 2);
            break;
        }
    }

    if (!restore.saved.empty()) {
        Assimp::Exporter exporter;
        exporter.ExportToBlob(scene, "stl");
    }

    return 0;
}
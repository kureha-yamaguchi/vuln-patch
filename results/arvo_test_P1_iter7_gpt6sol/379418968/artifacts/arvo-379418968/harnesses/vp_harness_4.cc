#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the PoC's bytes-to-importer mapping, but reject mutations that
    // change its identifying prefix and may select an unrelated importer.
    static const uint8_t prefix[] = {
        'L', 'W', 'M', 'O', '\n', 'A', 'd', 'd', 'C', 'a',
        'L', 'W', 'M', 'O', '\n', '(', 'W', 'M', 'N', '\n'
    };
    if (size < sizeof(prefix) + 4 || size > 8192 ||
        std::memcmp(data, prefix, sizeof(prefix)) != 0) {
        return 0;
    }

    Assimp::Importer importer;
    // Do not run SplitLargeMeshes or other post-processing stages on the
    // malformed input. In particular, preserve the imported face references.
    const aiScene *scene = importer.ReadFileFromMemory(data, size, 0, nullptr);
    if (!scene || !scene->mMeshes) {
        return 0;
    }

    const uint32_t faceIndex =
        uint32_t(data[size - 4]) |
        (uint32_t(data[size - 3]) << 8) |
        (uint32_t(data[size - 2]) << 16) |
        (uint32_t(data[size - 1]) << 24);

    // Change only a face reference, not the node structure or vertex storage.
    bool changed = false;
    for (unsigned int i = 0; i < scene->mNumMeshes; ++i) {
        aiMesh *mesh = scene->mMeshes[i];
        if (!mesh || !mesh->mVertices || !mesh->mNumVertices ||
            !mesh->mFaces) {
            continue;
        }
        for (unsigned int j = 0; j < mesh->mNumFaces; ++j) {
            aiFace &face = mesh->mFaces[j];
            if (face.mNumIndices && face.mIndices) {
                face.mIndices[0] = faceIndex; // Deliberately not bounded by mNumVertices.
                changed = true;
                break;
            }
        }
        if (changed) {
            break;
        }
    }
    if (!changed) {
        return 0;
    }

    Assimp::ExportProperties properties;
    properties.SetPropertyBool("bJoinIdenticalVertices", false);

    Assimp::Exporter exporter;
    // Zero export preprocessing avoids SceneCombiner::Copy. Exercise binary
    // FBX's unjoined-vertex remapping directly.
    exporter.ExportToBlob(scene, "fbx", 0, &properties);
    return 0;
}
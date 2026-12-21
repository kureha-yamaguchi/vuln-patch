#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 65536) {
        return 0;
    }

    // Keep the PoC's raw bytes-to-import mapping, but avoid the unrelated
    // SplitLargeMeshes post-processing path.
    const unsigned int importFlags =
            aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes;

    Assimp::Importer importer;
    const aiScene *scene =
            importer.ReadFileFromMemory(data, size, importFlags, nullptr);
    if (scene == nullptr || scene->mMeshes == nullptr) {
        return 0;
    }

    // Take the replacement face index from source bytes away from the magic
    // header. Preserve its full 32-bit range.
    const size_t offset = size / 2;
    const uint32_t index =
            uint32_t(data[offset]) |
            (uint32_t(data[offset + 1]) << 8) |
            (uint32_t(data[offset + 2]) << 16) |
            (uint32_t(data[offset + 3]) << 24);

    // Change an importer-owned face reference, not its vertex allocation.
    // STEP must handle a face index that does not identify a mesh vertex.
    bool changed = false;
    for (unsigned int mi = 0; mi < scene->mNumMeshes && !changed; ++mi) {
        aiMesh *mesh = scene->mMeshes[mi];
        if (mesh == nullptr || mesh->mFaces == nullptr) {
            continue;
        }
        for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
            aiFace &face = mesh->mFaces[fi];
            if (face.mNumIndices != 0 && face.mIndices != nullptr) {
                face.mIndices[0] = index;
                changed = true;
                break;
            }
        }
    }

    if (changed) {
        Assimp::Exporter exporter;
        exporter.ExportToBlob(scene, "step");
    }

    return 0;
}
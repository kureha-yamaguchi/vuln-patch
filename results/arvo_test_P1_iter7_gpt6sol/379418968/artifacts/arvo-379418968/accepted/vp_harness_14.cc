#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Preserve the recorded PoC's input mapping while keeping mutations in
    // its original input dialect, rather than probing unrelated parsers.
    static const uint8_t prefix[] = {
        0x4c, 0x57, 0x4d, 0x4f, 0x0a, 0x41, 0x64, 0x64,
        0x43, 0x61, 0x4c, 0x57, 0x4d, 0x4f, 0x0a, 0x28
    };
    if (size < 256 || size > 2048 ||
        std::memcmp(data, prefix, sizeof(prefix)) != 0) {
        return 0;
    }

    // Attach once: detaching destroys the predefined stream's callback.
    static aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    static const bool attached = [] {
        aiAttachLogStream(&stream);
        return true;
    }();
    (void)attached;

    Assimp::Importer importer;
    const unsigned int import_flags =
        aiProcessPreset_TargetRealtime_Quality &
        ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes);
    const aiScene *scene =
        importer.ReadFileFromMemory(data, size, import_flags, nullptr);
    if (scene == nullptr || scene->mMeshes == nullptr) {
        return 0;
    }

    // Change one face reference, not the mesh's allocations or face layout.
    // Every value of the fuzz-controlled byte produces an out-of-range
    // reference, including zero.
    bool changed = false;
    for (unsigned int mi = 0; mi < scene->mNumMeshes && !changed; ++mi) {
        aiMesh *mesh = scene->mMeshes[mi];
        if (mesh == nullptr || mesh->mVertices == nullptr ||
            mesh->mNumVertices == 0 || mesh->mFaces == nullptr) {
            continue;
        }
        for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
            aiFace &face = mesh->mFaces[fi];
            if (face.mNumIndices == 0 || face.mIndices == nullptr) {
                continue;
            }
            face.mIndices[0] =
                mesh->mNumVertices + static_cast<unsigned int>(data[size - 1]);
            changed = true;
            break;
        }
    }
    if (!changed) {
        return 0;
    }

    Assimp::Exporter exporter;
    // Exercise STEP's direct-file public route before its blob route.
    exporter.Export(scene, "step", "/dev/null", 0u, nullptr);
    exporter.ExportToBlob(scene, "step");
    return 0;
}
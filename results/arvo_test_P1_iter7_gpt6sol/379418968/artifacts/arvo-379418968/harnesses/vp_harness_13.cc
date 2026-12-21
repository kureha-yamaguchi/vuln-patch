#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 65536) {
        return 0;
    }

    // Attach once: detaching and reusing a predefined stream across
    // iterations would leave the library with a stale callback.
    static const bool logging_initialized = [] {
        aiLogStream stream =
                aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        return true;
    }();
    (void)logging_initialized;

    Assimp::Importer importer;
    const unsigned int import_flags =
            aiProcessPreset_TargetRealtime_Quality &
            ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes);

    // Keep the PoC's bytes-to-import mapping; omit only the unrelated
    // SplitLargeMeshes post-processing stage.
    const aiScene *scene =
            importer.ReadFileFromMemory(data, size, import_flags, nullptr);
    if (scene == nullptr) {
        return 0;
    }

    // Give the fuzzer all 32 bits of a face reference, including values
    // beyond the mesh's vertex count.
    const unsigned int index =
            static_cast<unsigned int>(data[0]) |
            (static_cast<unsigned int>(data[1]) << 8) |
            (static_cast<unsigned int>(data[2]) << 16) |
            (static_cast<unsigned int>(data[3]) << 24);

    bool changed_face = false;
    for (unsigned int mi = 0; mi < scene->mNumMeshes && !changed_face; ++mi) {
        aiMesh *mesh = scene->mMeshes[mi];
        if (mesh == nullptr || mesh->mNumVertices == 0 ||
                mesh->mVertices == nullptr || mesh->mFaces == nullptr) {
            continue;
        }
        for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
            aiFace &face = mesh->mFaces[fi];
            if (face.mNumIndices != 0 && face.mIndices != nullptr) {
                face.mIndices[face.mNumIndices - 1] = index;
                changed_face = true;
                break;
            }
        }
    }
    if (!changed_face) {
        return 0;
    }

    Assimp::Exporter exporter;

    // Exercise STEP's direct-file entry point before the blob entry point.
    // Both operate on the imported scene with the fuzz-controlled reference.
    const char *path = "/tmp/assimp_step_face_variant.stp";
    exporter.Export(scene, "step", path, 0, nullptr);
    std::remove(path);
    exporter.ExportToBlob(scene, "step", 0, nullptr);

    return 0;
}
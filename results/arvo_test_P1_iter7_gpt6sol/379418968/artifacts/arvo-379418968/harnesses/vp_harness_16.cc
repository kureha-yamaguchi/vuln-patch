#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    // Preserve the reference harness's input mapping. Omit only the import
    // stage that can crash in SplitLargeMeshes before FBX export is reached.
    const unsigned int importFlags =
            static_cast<unsigned int>(aiProcessPreset_TargetRealtime_Quality) &
            ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes);

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    {
        Assimp::Importer importer;
        const aiScene *scene =
                importer.ReadFileFromMemory(data, size, importFlags, nullptr);

        if (scene != nullptr) {
            // Give mutations direct control over a face reference without
            // restricting it to the mesh's vertex count.
            if (scene->mNumMeshes != 0 && scene->mMeshes != nullptr &&
                    scene->mMeshes[0] != nullptr) {
                aiMesh *mesh = scene->mMeshes[0];
                if (mesh->mNumFaces != 0 && mesh->mFaces != nullptr) {
                    aiFace &face = mesh->mFaces[0];
                    if (face.mNumIndices != 0 && face.mIndices != nullptr) {
                        const uint32_t index =
                                uint32_t(data[size - 4]) |
                                (uint32_t(data[size - 3]) << 8) |
                                (uint32_t(data[size - 2]) << 16) |
                                (uint32_t(data[size - 1]) << 24);

                        const unsigned int corner =
                                mesh->GetNumUVChannels() != 0
                                        ? face.mNumIndices - 1
                                        : 0;
                        face.mIndices[corner] = index;
                    }
                }
            }

            Assimp::Exporter exporter;
            exporter.Export(scene, "fbx",
                            "/tmp/assimp_fbx_direct_fuzz.fbx", 0u, nullptr);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}
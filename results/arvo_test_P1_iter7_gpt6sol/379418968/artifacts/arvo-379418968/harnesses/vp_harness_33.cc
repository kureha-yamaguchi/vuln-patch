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

    {
        Assimp::Importer importer;
        const aiScene *scene = importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

        // Keep this route focused on face-index remapping rather than
        // skeletal-mesh export. HasBones is evaluated on the imported scene
        // before entering the FBX exporter.
        bool geometryOnly = scene != nullptr && scene->mNumMeshes != 0 &&
                            scene->mMeshes != nullptr;
        if (geometryOnly) {
            for (unsigned int i = 0; i < scene->mNumMeshes; ++i) {
                if (scene->mMeshes[i] == nullptr ||
                    scene->mMeshes[i]->HasBones()) {
                    geometryOnly = false;
                    break;
                }
            }
        }

        if (geometryOnly) {
            Assimp::ExportProperties properties;
            properties.SetPropertyBool("bJoinIdenticalVertices", false);

            Assimp::Exporter exporter;
            exporter.ExportToBlob(scene, "fbx", 0, &properties);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}
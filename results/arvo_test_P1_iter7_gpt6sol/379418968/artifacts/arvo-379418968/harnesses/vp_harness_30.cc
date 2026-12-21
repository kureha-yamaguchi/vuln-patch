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

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (scene != nullptr) {
        // Inspect the imported meshes before export. Colored meshes exercise
        // the export-preprocessing path as well as the no-join FBX path.
        bool hasVertexColors = false;
        for (unsigned int i = 0; i < scene->mNumMeshes; ++i) {
            const aiMesh *mesh = scene->mMeshes[i];
            if (mesh != nullptr && mesh->HasVertexColors(0)) {
                hasVertexColors = true;
            }
        }

        Assimp::ExportProperties properties;
        properties.SetPropertyBool("bJoinIdenticalVertices", false);

        Assimp::Exporter exporter;
        const unsigned int preprocessing =
                hasVertexColors ? aiProcessPreset_TargetRealtime_Quality : 0u;
        exporter.ExportToBlob(scene, "fbx", preprocessing, &properties);
    }

    // The predefined stream is obtained afresh on every invocation: detaching
    // it must not leave a cached callback for the next fuzz input.
    aiDetachLogStream(&stream);
    return 0;
}
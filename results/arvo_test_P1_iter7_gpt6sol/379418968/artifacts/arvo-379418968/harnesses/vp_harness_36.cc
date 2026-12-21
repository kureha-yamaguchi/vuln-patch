#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the PoC's bytes-to-import mapping unchanged. Restrict mutations to
    // the PoC's input dialect rather than driving unrelated import formats.
    if (size < 5 || size > 2048 || std::memcmp(data, "LWMO\n", 5) != 0) {
        return 0;
    }

    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (scene == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Exercise the mesh-attribute path before export. Scenes with attributes
    // also exercise repeated export with vertex joining disabled.
    bool repeatExport = false;
    for (unsigned int i = 0; i < scene->mNumMeshes; ++i) {
        const aiMesh *mesh = scene->mMeshes[i];
        if (mesh != nullptr && mesh->mNumFaces != 0) {
            if (mesh->HasVertexColors(0) || mesh->HasBones()) {
                repeatExport = true;
            }
        }
    }

    Assimp::ExportProperties properties;
    properties.SetPropertyBool("bJoinIdenticalVertices", false);

    Assimp::Exporter exporter;
    exporter.ExportToBlob(scene, "fbx", 0, &properties);
    if (repeatExport) {
        exporter.ExportToBlob(scene, "fbx", 0, &properties);
    }

    aiDetachLogStream(&stream);
    return 0;
}
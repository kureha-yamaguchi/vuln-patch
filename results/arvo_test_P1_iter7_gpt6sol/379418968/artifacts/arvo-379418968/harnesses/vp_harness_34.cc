#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Obtain a fresh stream for each attachment: detaching releases it.
    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    {
        Assimp::Importer importer;
        const aiScene *scene = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

        if (scene != nullptr) {
            bool has_vertex_colors = false;
            bool has_invalid_face_reference = false;

            for (unsigned int mi = 0; mi < scene->mNumMeshes; ++mi) {
                const aiMesh *mesh = scene->mMeshes[mi];
                if (mesh == nullptr) {
                    continue;
                }

                // Exercise the mesh attribute path used by FBX geometry
                // output, and use it to select an additional export mode.
                has_vertex_colors |= mesh->HasVertexColors(0);

                if (mesh->mFaces == nullptr) {
                    has_invalid_face_reference = true;
                    continue;
                }
                for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
                    const aiFace &face = mesh->mFaces[fi];
                    if (face.mNumIndices == 0 || face.mIndices == nullptr) {
                        has_invalid_face_reference = true;
                        continue;
                    }
                    for (unsigned int vi = 0; vi < face.mNumIndices; ++vi) {
                        if (face.mIndices[vi] >= mesh->mNumVertices) {
                            has_invalid_face_reference = true;
                        }
                    }
                }
            }

            Assimp::ExportProperties properties;
            properties.SetPropertyBool("bJoinIdenticalVertices", false);

            // Preserve the direct route for malformed faces, including the
            // seed. Colored scenes with valid references additionally exercise
            // winding-order preprocessing before binary FBX export.
            const unsigned int export_steps =
                has_vertex_colors && !has_invalid_face_reference
                    ? aiProcess_FlipWindingOrder
                    : 0;

            Assimp::Exporter exporter;
            exporter.ExportToBlob(scene, "fbx", export_steps, &properties);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}
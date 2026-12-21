#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <memory>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > 65536) {
        return 0;
    }

    // Keep the PoC's bytes-to-import mapping. Omit the post-processing stage
    // that can crash before the FBX exporter is reached.
    Assimp::Importer importer;
    const aiScene *imported = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality &
                    ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes),
            nullptr);
    if (!imported || !imported->mMeshes) {
        return 0;
    }

    const aiMesh *source = nullptr;
    for (unsigned int i = 0; i < imported->mNumMeshes; ++i) {
        const aiMesh *candidate = imported->mMeshes[i];
        if (!candidate || !candidate->mVertices || !candidate->mFaces ||
                candidate->mNumVertices == 0 ||
                candidate->mNumVertices > 4096 ||
                candidate->mNumFaces == 0 ||
                candidate->mNumFaces > 256) {
            continue;
        }

        bool usable = true;
        for (unsigned int f = 0; f < candidate->mNumFaces; ++f) {
            const aiFace &face = candidate->mFaces[f];
            if (!face.mIndices || face.mNumIndices == 0 ||
                    face.mNumIndices > 4) {
                usable = false;
                break;
            }
        }
        if (usable) {
            source = candidate;
            break;
        }
    }
    if (!source) {
        return 0;
    }

    // Give Exporter::Export a canonical node/material structure rather than
    // copying potentially malformed imported nodes. Preserve the imported
    // mesh's vertex and face counts and its face indices.
    std::unique_ptr<aiScene> scene(new aiScene());
    scene->mNumMaterials = 1;
    scene->mMaterials = new aiMaterial *[1]{new aiMaterial()};

    scene->mNumMeshes = 1;
    scene->mMeshes = new aiMesh *[1]{new aiMesh()};
    aiMesh *mesh = scene->mMeshes[0];
    mesh->mMaterialIndex = 0;
    mesh->mPrimitiveTypes = source->mPrimitiveTypes;
    mesh->mNumVertices = source->mNumVertices;
    mesh->mVertices = new aiVector3D[mesh->mNumVertices];
    for (unsigned int v = 0; v < mesh->mNumVertices; ++v) {
        mesh->mVertices[v] = source->mVertices[v];
    }

    mesh->mNumFaces = source->mNumFaces;
    mesh->mFaces = new aiFace[mesh->mNumFaces];
    for (unsigned int f = 0; f < mesh->mNumFaces; ++f) {
        const aiFace &from = source->mFaces[f];
        aiFace &to = mesh->mFaces[f];
        to.mNumIndices = from.mNumIndices;
        to.mIndices = new unsigned int[to.mNumIndices];
        for (unsigned int j = 0; j < to.mNumIndices; ++j) {
            to.mIndices[j] = from.mIndices[j];
        }
    }

    scene->mRootNode = new aiNode();
    scene->mRootNode->mName.Set("root");
    scene->mRootNode->mNumMeshes = 1;
    scene->mRootNode->mMeshes = new unsigned int[1]{0};

    // Use all 32 bits: values at, below, and above mNumVertices remain
    // discoverable. Place the controlled reference in a face FBX will emit.
    const uint32_t faceIndex =
            uint32_t(data[size - 4]) |
            (uint32_t(data[size - 3]) << 8) |
            (uint32_t(data[size - 2]) << 16) |
            (uint32_t(data[size - 1]) << 24);
    aiFace &face = mesh->mFaces[0];
    face.mIndices[face.mNumIndices - 1] = faceIndex;

    Assimp::ExportProperties properties;
    properties.SetPropertyBool("bJoinIdenticalVertices", false);
    Assimp::Exporter exporter;
    exporter.ExportToBlob(scene.get(), "fbx", 0, &properties);
    return 0;
}
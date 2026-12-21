#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

static uint32_t ReadU32(const uint8_t *p) {
    return uint32_t(p[0]) |
           (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep mutations in the PoC's source dialect, rather than sending them
    // through unrelated importers such as OpenGEX.
    if (size < 26 || size > 16384 ||
        std::memcmp(data, "LWMO\nAddCa", 10) != 0) {
        return 0;
    }

    Assimp::Importer importer;
    const unsigned int importFlags =
        aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes;
    const aiScene *scene =
        importer.ReadFileFromMemory(data, size, importFlags, nullptr);
    if (!scene || !scene->mMeshes) {
        return 0;
    }

    aiMesh *mesh = nullptr;
    aiFace *triangle = nullptr;
    for (unsigned int mi = 0; mi < scene->mNumMeshes && !triangle; ++mi) {
        aiMesh *candidate = scene->mMeshes[mi];
        if (!candidate || !candidate->mVertices || !candidate->mFaces ||
            candidate->mNumVertices < 3) {
            continue;
        }
        for (unsigned int fi = 0; fi < candidate->mNumFaces; ++fi) {
            aiFace &face = candidate->mFaces[fi];
            if (face.mNumIndices == 3 && face.mIndices) {
                mesh = candidate;
                triangle = &face;
                break;
            }
        }
    }
    if (!triangle) {
        return 0;
    }

    const unsigned int originalVertices = mesh->mNumVertices;

    // Supply normals so export preprocessing need not generate face normals
    // by dereferencing the deliberately invalid face index.
    if (!mesh->mNormals) {
        mesh->mNormals = new aiVector3D[originalVertices];
        for (unsigned int i = 0; i < originalVertices; ++i) {
            mesh->mNormals[i] = aiVector3D(0.0f, 0.0f, 1.0f);
        }
    }

    const unsigned int countChoice =
        unsigned(data[24]) | (unsigned(data[25]) << 8);
    mesh->mNumVertices = 3 + countChoice % (originalVertices - 2);

    // Keep other references within the new vertex count. The selected
    // triangle alone carries the fuzz-controlled, unrestricted index.
    for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
        aiFace &face = mesh->mFaces[fi];
        if (!face.mIndices) {
            continue;
        }
        for (unsigned int vi = 0; vi < face.mNumIndices; ++vi) {
            face.mIndices[vi] %= mesh->mNumVertices;
        }
    }
    triangle->mIndices[0] = 0;
    triangle->mIndices[1] = 1;
    triangle->mIndices[2] = ReadU32(data + 10);

    Assimp::Exporter exporter;
    // Exercise the sibling STL geometry path before the anchored FBX path.
    exporter.ExportToBlob(scene, "stl");
    exporter.ExportToBlob(scene, "fbx");
    return 0;
}
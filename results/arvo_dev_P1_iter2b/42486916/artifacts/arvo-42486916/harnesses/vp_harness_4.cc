#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace Assimp;

// Check that every face index of every mesh is within the mesh's vertex range,
// and that every mesh references an existing material. Any correct importer
// must produce a scene satisfying this, even without post-processing.
static void CheckSceneConsistency(const aiScene *sc, const char *tag) {
    if (!sc) return;
    if (sc->mNumMeshes && !sc->mMeshes) {
        fprintf(stderr, "[oracle:%s-meshes] mNumMeshes=%u but mMeshes==NULL\n", tag, sc->mNumMeshes);
        std::abort();
    }
    for (unsigned int m = 0; m < sc->mNumMeshes; ++m) {
        const aiMesh *mesh = sc->mMeshes[m];
        if (!mesh) continue;
        if (sc->mNumMaterials > 0 && mesh->mMaterialIndex >= sc->mNumMaterials) {
            fprintf(stderr, "[oracle:%s-matidx] mesh %u material index %u >= %u\n",
                    tag, m, mesh->mMaterialIndex, sc->mNumMaterials);
            std::abort();
        }
        if (!mesh->mFaces) continue;
        for (unsigned int f = 0; f < mesh->mNumFaces; ++f) {
            const aiFace &face = mesh->mFaces[f];
            if (!face.mIndices) continue;
            for (unsigned int i = 0; i < face.mNumIndices; ++i) {
                if (face.mIndices[i] >= mesh->mNumVertices) {
                    fprintf(stderr, "[oracle:%s-faceidx] mesh %u face %u index %u >= numVertices %u\n",
                            tag, m, f, face.mIndices[i], mesh->mNumVertices);
                    std::abort();
                }
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    if (data == nullptr || dataSize == 0) return 0;

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Route 1: plain C API entry point with an explicit "obj" hint, forcing the
    // OBJ importer by extension rather than by content sniffing. The magic
    // memory filename prefix is preserved, so 'mtllib $$$___magic___$$$'
    // still resolves back to the same in-memory buffer as the MTL library.
    {
        const aiScene *csc = aiImportFileFromMemory(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(dataSize),
            0u, "obj");
        if (csc) {
            CheckSceneConsistency(csc, "capi-raw");

            aiMemoryInfo info;
            memset(&info, 0, sizeof(info));
            aiGetMemoryRequirements(csc, &info);

            // Post-process separately (split read/postprocess route).
            const aiScene *pp = aiApplyPostProcessing(csc,
                aiProcess_ValidateDataStructure | aiProcess_Triangulate |
                aiProcess_JoinIdenticalVertices);
            if (pp) {
                CheckSceneConsistency(pp, "capi-pp");
                aiReleaseImport(pp);
            }
            // if pp is NULL, aiApplyPostProcessing already released the scene
        }
    }

    // Route 2: C++ Importer, same bytes-to-API mapping as the reference harness
    // (no hint), but importing raw first and running post-processing as a
    // separate step afterwards.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(data, dataSize, 0u, nullptr);
        if (sc) {
            CheckSceneConsistency(sc, "cpp-raw");

            aiMemoryInfo info;
            memset(&info, 0, sizeof(info));
            importer.GetMemoryRequirements(info);

            const aiScene *pp = importer.ApplyPostProcessing(aiProcessPreset_TargetRealtime_Quality);
            if (pp) {
                CheckSceneConsistency(pp, "cpp-pp");
            }
        }
        (void)importer.GetErrorString();

        // Re-entrant use of the same Importer instance: import again with
        // validation on, exercising re-parse of the MTL region with state
        // left over from the previous import.
        const aiScene *sc2 = importer.ReadFileFromMemory(data, dataSize,
            aiProcess_ValidateDataStructure, "obj");
        if (sc2) {
            CheckSceneConsistency(sc2, "cpp-reentrant");
        }
        importer.FreeScene();
    }

    aiDetachLogStream(&stream);
    return 0;
}
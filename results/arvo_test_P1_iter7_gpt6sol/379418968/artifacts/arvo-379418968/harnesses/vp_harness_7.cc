#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6 || size > (1u << 20)) {
        return 0;
    }

    // Leave the source bytes unchanged for the importer. Carve independent
    // controls from the tail so mutations need not destroy the source header.
    const unsigned int faceIndex =
            static_cast<unsigned int>(data[size - 4]) |
            (static_cast<unsigned int>(data[size - 3]) << 8) |
            (static_cast<unsigned int>(data[size - 2]) << 16) |
            (static_cast<unsigned int>(data[size - 1]) << 24);
    const unsigned int indexPosition = data[size - 6] % 3;

    // Acquire a fresh stream for this invocation: detaching it releases its
    // backing storage, so it must never be reused by a later invocation.
    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    {
        Assimp::Importer importer;

        // Do not run the realtime preset: its SplitLargeMeshes stage can
        // crash during import, before the exporter sees the test scene.
        const aiScene *scene =
                importer.ReadFileFromMemory(data, size, 0, nullptr);

        if (scene != nullptr && scene->mMeshes != nullptr) {
            aiMesh *target = nullptr;
            aiFace *triangle = nullptr;

            for (unsigned int mi = 0; mi < scene->mNumMeshes; ++mi) {
                aiMesh *mesh = scene->mMeshes[mi];
                if (mesh == nullptr || mesh->mVertices == nullptr ||
                        mesh->mNumVertices == 0 || mesh->mFaces == nullptr) {
                    continue;
                }

                for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
                    aiFace &face = mesh->mFaces[fi];
                    if (face.mIndices != nullptr && face.mNumIndices >= 3) {
                        target = mesh;
                        triangle = &face;
                        break;
                    }
                }
                if (triangle != nullptr) {
                    break;
                }
            }

            if (triangle != nullptr) {
                // Only reduce the declared vertex count; mVertices still
                // contains at least this many elements. Do not constrain
                // faceIndex to that count.
                target->mNumVertices =
                        1 + (static_cast<unsigned int>(data[size - 5]) %
                             target->mNumVertices);

                triangle->mNumIndices = 3;
                triangle->mIndices[0] = 0;
                triangle->mIndices[1] = 0;
                triangle->mIndices[2] = 0;
                triangle->mIndices[indexPosition] = faceIndex;

                Assimp::Exporter exporter;
                exporter.ExportToBlob(scene, "stl");
            }
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}
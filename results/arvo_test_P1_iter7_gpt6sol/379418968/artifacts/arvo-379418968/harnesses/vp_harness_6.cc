#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>

namespace {

unsigned int ReadU32LE(const uint8_t *p) {
    return static_cast<unsigned int>(p[0]) |
           (static_cast<unsigned int>(p[1]) << 8) |
           (static_cast<unsigned int>(p[2]) << 16) |
           (static_cast<unsigned int>(p[3]) << 24);
}

struct LogGuard {
    aiLogStream *stream;
    ~LogGuard() { aiDetachLogStream(stream); }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 17) {
        return 0;
    }

    static aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);
    LogGuard logGuard{&stream};

    Assimp::Importer importer;

    // Retain the PoC's raw data-and-size import mapping, but do not run the
    // unrelated SplitLargeMeshes post-processing stage.
    const unsigned int processing =
            aiProcessPreset_TargetRealtime_Quality &
            ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes);
    const aiScene *source =
            importer.ReadFileFromMemory(data, size, processing, nullptr);
    if (!source || !source->mMeshes) {
        return 0;
    }

    const aiMesh *sourceMesh = nullptr;
    for (unsigned int i = 0; i < source->mNumMeshes; ++i) {
        const aiMesh *candidate = source->mMeshes[i];
        if (candidate && candidate->mVertices && candidate->mNumVertices) {
            sourceMesh = candidate;
            break;
        }
    }
    if (!sourceMesh) {
        return 0;
    }

    // Give STL one isolated, exportable triangle. Its vertex storage is
    // correctly sized; only its face references can violate that bound.
    aiScene variant;
    variant.mRootNode = new aiNode();
    variant.mNumMeshes = 1;
    variant.mMeshes = new aiMesh *[1];
    aiMesh *mesh = new aiMesh();
    variant.mMeshes[0] = mesh;

    variant.mRootNode->mNumMeshes = 1;
    variant.mRootNode->mMeshes = new unsigned int[1]{0};

    mesh->mPrimitiveTypes = aiPrimitiveType_TRIANGLE;
    mesh->mNumVertices = 1u + static_cast<unsigned int>(data[0]);
    mesh->mVertices = new aiVector3D[mesh->mNumVertices];
    for (unsigned int i = 0; i < mesh->mNumVertices; ++i) {
        mesh->mVertices[i] =
                sourceMesh->mVertices[i % sourceMesh->mNumVertices];
    }

    mesh->mNumFaces = 1;
    mesh->mFaces = new aiFace[1];
    aiFace &face = mesh->mFaces[0];
    face.mNumIndices = 3;
    face.mIndices = new unsigned int[3];

    // The seeded PoC immediately supplies nearby out-of-range references.
    // Mutations can also select unrestricted 32-bit face indices.
    if (data[4] & 1u) {
        face.mIndices[0] = ReadU32LE(data + 5);
        face.mIndices[1] = ReadU32LE(data + 9);
        face.mIndices[2] = ReadU32LE(data + 13);
    } else {
        face.mIndices[0] = data[1];
        face.mIndices[1] = data[2];
        face.mIndices[2] = data[3];
    }

    Assimp::Exporter exporter;
    exporter.ExportToBlob(&variant, "stl");

    // Keep the original FBX route after the sibling route, so it cannot
    // prevent STL from processing the fuzz-controlled triangle first.
    exporter.ExportToBlob(source, "fbx");
    return 0;
}
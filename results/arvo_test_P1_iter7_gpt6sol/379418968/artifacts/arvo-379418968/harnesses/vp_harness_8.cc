#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace {

struct ScopedLogStream {
    aiLogStream stream;

    ScopedLogStream()
            : stream(aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr)) {
        aiAttachLogStream(&stream);
    }

    ~ScopedLogStream() {
        aiDetachLogStream(&stream);
    }
};

bool SetInvalidTriangleIndex(const aiScene *scene, uint8_t offset,
                             uint8_t position) {
    if (!scene || !scene->mMeshes) {
        return false;
    }

    bool changed = false;
    for (unsigned int mi = 0; mi < scene->mNumMeshes; ++mi) {
        aiMesh *mesh = scene->mMeshes[mi];
        if (!mesh || !mesh->mVertices || !mesh->mFaces ||
            mesh->mNumVertices == 0 || mesh->mNumVertices > 65536) {
            continue;
        }

        for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
            aiFace &face = mesh->mFaces[fi];
            if (face.mNumIndices != 3 || !face.mIndices) {
                continue;
            }

            // The imported scene owns this face. Keep its triangle shape and
            // allocation intact, but violate the vertex-index invariant.
            face.mIndices[position % 3] = mesh->mNumVertices +
                                           static_cast<unsigned int>(offset);
            changed = true;
            break;
        }
    }
    return changed;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Preserve the PoC's source dialect while preventing unrelated importers,
    // including OpenGEX, from interpreting arbitrary mutations.
    static const char header[] = "LWMO\nAddCaLWMO\n";
    if (size < sizeof(header) - 1 || size > 8192 ||
        std::memcmp(data, header, sizeof(header) - 1) != 0) {
        return 0;
    }

    ScopedLogStream log;
    Assimp::Importer importer;

    // Preserve the reference harness's raw (data, size) import mapping.
    // SplitLargeMeshes is excluded because its import-time failure is
    // unrelated to export-time face-index handling.
    const unsigned int flags =
            aiProcessPreset_TargetRealtime_Quality &
            ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes);
    const aiScene *scene =
            importer.ReadFileFromMemory(data, size, flags, nullptr);
    if (!scene) {
        return 0;
    }

    Assimp::Exporter exporter;
    if (SetInvalidTriangleIndex(scene, data[size - 1], data[size - 2])) {
        // Exercise the assigned sibling path before the known FBX path.
        exporter.ExportToBlob(scene, "stl");
    }

    // A second, fixed-dialect container lets mutations vary a small,
    // exportable triangle mesh without relying on importer format detection.
    std::string obj = "o fuzz\nv 0 0 0\nv 1 0 0\nv 0 1 0\n";
    const unsigned int extra_vertices =
            static_cast<unsigned int>(data[sizeof(header) - 1] & 7);
    for (unsigned int i = 0; i < extra_vertices; ++i) {
        obj += "v ";
        obj += std::to_string(i + 2);
        obj += " 1 0\n";
    }
    obj += "f 1 2 3\n";

    Assimp::Importer obj_importer;
    const aiScene *obj_scene = obj_importer.ReadFileFromMemory(
            obj.data(), obj.size(), aiProcess_Triangulate, "obj");
    if (SetInvalidTriangleIndex(
                obj_scene, data[sizeof(header)], data[sizeof(header) + 1])) {
        exporter.ExportToBlob(obj_scene, "stl");
    }

    // Keep the original WriteObjects route reachable after both STL routes.
    exporter.ExportToBlob(scene, "fbx");
    return 0;
}
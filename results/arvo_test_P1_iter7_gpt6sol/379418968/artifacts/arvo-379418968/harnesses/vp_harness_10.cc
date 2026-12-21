#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <string>

namespace {

struct LogSetup {
    aiLogStream stream;

    LogSetup()
        : stream(aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr)) {
        aiAttachLogStream(&stream);
    }

    ~LogSetup() {
        aiDetachLogStream(&stream);
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static LogSetup log;
    (void)log;

    if (size < 4) {
        return 0;
    }

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    if (scene == nullptr) {
        return 0;
    }

    // Preserve the reference harness's input mapping. Once imported, let four
    // fuzz bytes range over the entire face-index field, including indices
    // beyond the mesh's vertex array.
    const size_t offset = size - 4;
    const unsigned int index =
        static_cast<unsigned int>(data[offset]) |
        (static_cast<unsigned int>(data[offset + 1]) << 8) |
        (static_cast<unsigned int>(data[offset + 2]) << 16) |
        (static_cast<unsigned int>(data[offset + 3]) << 24);

    for (unsigned int mi = 0; mi < scene->mNumMeshes; ++mi) {
        aiMesh *mesh = scene->mMeshes[mi];
        if (mesh == nullptr || mesh->mFaces == nullptr) {
            continue;
        }
        bool changed = false;
        for (unsigned int fi = 0; fi < mesh->mNumFaces; ++fi) {
            aiFace &face = mesh->mFaces[fi];
            if (face.mNumIndices != 0 && face.mIndices != nullptr) {
                face.mIndices[face.mNumIndices - 1] = index;
                changed = true;
                break;
            }
        }
        if (changed) {
            break;
        }
    }

    Assimp::Exporter exporter;

    // Exercise the distinct direct-file STEP route first. /dev/null avoids
    // retaining an output file between fuzz iterations.
    exporter.Export(scene, std::string("step"), std::string("/dev/null"),
                    0, nullptr);

    // Exercise the assigned in-memory STEP route on the same scene.
    exporter.ExportToBlob(scene, std::string("step"), 0, nullptr);
    return 0;
}
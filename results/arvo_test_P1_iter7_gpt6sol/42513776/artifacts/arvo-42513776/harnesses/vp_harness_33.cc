#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

void Put16(std::vector<uint8_t> &out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void Put32(std::vector<uint8_t> &out, uint32_t value) {
    for (unsigned int shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

uint32_t Read32(const uint8_t *p) {
    return uint32_t(p[0]) |
           (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 65536) {
        return 0;
    }

    // Keep the recorded input as the object-name bytes. Its lack of a NUL
    // makes the object-name scan test the end of the constructed file.
    uint32_t objectLength = static_cast<uint32_t>(6 + size);
    uint32_t editLength = static_cast<uint32_t>(6 + objectLength);
    uint32_t mainLength = static_cast<uint32_t>(6 + editLength);

    // Mutation of each selector exposes the entire 32-bit declared-length
    // range without preventing the recorded seed from reaching the name.
    if (size >= 15) {
        if (data[0] == 0xff) {
            objectLength = Read32(data + 1);
        }
        if (data[5] == 0xff) {
            editLength = Read32(data + 6);
        }
        if (data[10] == 0xff) {
            mainLength = Read32(data + 11);
        }
    }

    std::vector<uint8_t> file;
    file.reserve(size + 19);
    Put16(file, 0x4d4d); // Main chunk
    Put32(file, mainLength);
    Put16(file, 0x3d3d); // Edit chunk
    Put32(file, editLength);
    Put16(file, 0x4000); // Object block
    Put32(file, objectLength);
    file.insert(file.end(), data, data + size);

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    const aiScene *scene = aiImportFileFromMemory(
            reinterpret_cast<const char *>(file.data()),
            static_cast<unsigned int>(file.size()), 0, "3ds");
    if (scene) {
        aiReleaseImport(scene);
    } else {
        // A rejected unterminated name gets a second boundary test: a NUL
        // exists in the backing buffer, but outside every declared chunk.
        const char *error = aiGetErrorString();
        if (error && *error) {
            file.push_back(0);
            const aiScene *boundaryScene = aiImportFileFromMemory(
                    reinterpret_cast<const char *>(file.data()),
                    static_cast<unsigned int>(file.size()), 0, "3ds");
            if (boundaryScene) {
                aiReleaseImport(boundaryScene);
            }
        }
    }

    // Preserve the reference harness's exact bytes-to-API mapping as the
    // anchor, after both 3DS object-name routes have run.
    Assimp::Importer importer;
    importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}
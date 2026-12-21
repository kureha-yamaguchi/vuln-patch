#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 14) {
        return 0;
    }

    // The first seed takes the partial-header path. Mutations setting the
    // high bit also expose all four bytes of the nested chunk's size field.
    const size_t nestedBytes = (data[0] & 0x80)
            ? 6u + (data[0] & 7u)
            : 2u + (data[0] & 3u);

    std::vector<uint8_t> file;
    file.reserve(22 + nestedBytes);

    auto put16 = [&file](uint16_t value) {
        file.push_back(static_cast<uint8_t>(value));
        file.push_back(static_cast<uint8_t>(value >> 8));
    };
    auto put32 = [&file](uint32_t value) {
        for (unsigned shift = 0; shift < 32; shift += 8) {
            file.push_back(static_cast<uint8_t>(value >> shift));
        }
    };

    // MAIN3DS -> version -> EDIT3DS -> fuzz-controlled nested header.
    // Outer lengths describe the bytes actually supplied, so the importer
    // can enter the editor chunk before encountering the truncated header.
    put16(0x4d4d);
    put32(static_cast<uint32_t>(22 + nestedBytes));
    put16(0x0002);
    put32(10);
    put32(3);
    put16(0x3d3d);
    put32(static_cast<uint32_t>(6 + nestedBytes));
    file.insert(file.end(), data + 1, data + 1 + nestedBytes);

    aiLogStream logStream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&logStream);

    Assimp::Importer importer;

    // Exercise the 3DS nested-chunk reader before the recorded MD5 seed can
    // reach its already-known crash.
    importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");

    // Preserve the reference target's exact mapping of the original bytes
    // to the API, while also testing reuse of the importer.
    importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&logStream);
    return 0;
}
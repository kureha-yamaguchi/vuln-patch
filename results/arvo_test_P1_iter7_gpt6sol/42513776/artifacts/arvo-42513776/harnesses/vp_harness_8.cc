#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 5 || size > 65536) {
        return 0;
    }

    // Main chunk -> edit chunk -> background-bitmap chunk. Keep the name
    // bytes exactly as supplied, including whether they contain a NUL.
    std::vector<uint8_t> file(18 + size);
    const auto put16 = [&](size_t offset, uint16_t value) {
        file[offset] = static_cast<uint8_t>(value);
        file[offset + 1] = static_cast<uint8_t>(value >> 8);
    };
    const auto put32 = [&](size_t offset, uint32_t value) {
        for (unsigned int i = 0; i < 4; ++i) {
            file[offset + i] = static_cast<uint8_t>(value >> (8 * i));
        }
    };

    const uint32_t suppliedLength =
            uint32_t(data[0]) |
            (uint32_t(data[1]) << 8) |
            (uint32_t(data[2]) << 16) |
            (uint32_t(data[3]) << 24);
    // One mode keeps the bitmap chunk reachable for the initial seed;
    // the other exposes the entire 32-bit declared-length range.
    const uint32_t bitmapLength = (data[4] & 1)
            ? static_cast<uint32_t>(6 + size)
            : suppliedLength;

    put16(0, 0x4d4d);
    put32(2, static_cast<uint32_t>(file.size()));
    put16(6, 0x3d3d);
    put32(8, static_cast<uint32_t>(file.size() - 6));
    put16(12, 0x1100);
    put32(14, bitmapLength);
    std::memcpy(file.data() + 18, data, size);

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // No post-processing: failures here should come from parsing the
    // unterminated bitmap name, not material-removal processing.
    Assimp::Importer importer;
    importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");

    // Preserve the reference target's byte-for-byte memory input as a
    // separate anchor, after exercising the background-bitmap route.
    importer.ReadFileFromMemory(data, size, 0, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}
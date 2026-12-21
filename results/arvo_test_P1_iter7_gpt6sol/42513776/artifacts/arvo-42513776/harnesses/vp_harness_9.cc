#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

void Append16(std::vector<uint8_t> &out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void Append32(std::vector<uint8_t> &out, uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8)
        out.push_back(static_cast<uint8_t>(value >> shift));
}

uint32_t Read32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 13 || size > 16384)
        return 0;

    static aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Main 3DS -> edit chunk -> background-bitmap chunk. The PoC selects
    // container lengths matching the supplied bytes, so its unterminated
    // tail reaches the bitmap-name scan. Mutations can independently select
    // the full, unmodified 32-bit range for each declared chunk length.
    const size_t nameSize = size - 13;
    const uint32_t bitmapSize = static_cast<uint32_t>(6 + nameSize);
    const uint32_t editSize = 6 + bitmapSize;
    const uint32_t mainSize = 6 + editSize;
    const uint8_t lengthModes = data[0] ^ 0x4d;

    std::vector<uint8_t> file;
    file.reserve(18 + nameSize);
    Append16(file, 0x4d4d);
    Append32(file, (lengthModes & 1) ? Read32(data + 1) : mainSize);
    Append16(file, 0x3d3d);
    Append32(file, (lengthModes & 2) ? Read32(data + 5) : editSize);
    Append16(file, 0x1100);
    Append32(file, (lengthModes & 4) ? Read32(data + 9) : bitmapSize);
    file.insert(file.end(), data + 13, data + size);

    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    // Preserve the reference target's direct bytes-to-memory-import mapping
    // after the distinct 3DS route. No post-processing is needed to test
    // either parser's end-of-input handling.
    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(data, size, 0, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
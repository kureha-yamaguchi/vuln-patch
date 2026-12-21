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
    for (unsigned shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

uint32_t Read32(const uint8_t *data) {
    return static_cast<uint32_t>(data[0]) |
           (static_cast<uint32_t>(data[1]) << 8) |
           (static_cast<uint32_t>(data[2]) << 16) |
           (static_cast<uint32_t>(data[3]) << 24);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 4096) {
        return 0;
    }

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;

    if (size >= 16) {
        // Start with a valid main/edit/object nesting. Independent high bits
        // select unrestricted, fuzz-supplied chunk lengths instead.
        const uint32_t mainLength = (data[0] & 0x80)
                ? Read32(data + 3)
                : static_cast<uint32_t>(size + 18);
        const uint32_t editLength = (data[1] & 0x80)
                ? Read32(data + 7)
                : static_cast<uint32_t>(size + 12);
        const uint32_t objectLength = (data[2] & 0x80)
                ? Read32(data + 11)
                : static_cast<uint32_t>(size + 6);

        std::vector<uint8_t> file;
        file.reserve(size + 18);
        Append16(file, 0x4d4d); // Main chunk
        Append32(file, mainLength);
        Append16(file, 0x3d3d); // Edit chunk
        Append32(file, editLength);
        Append16(file, 0x4000); // Object block
        Append32(file, objectLength);

        // The original bytes are the object-name field. In particular, an
        // input without NUL tests the object's unterminated-name scan.
        file.insert(file.end(), data, data + size);
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    // Preserve the reference target's exact mapping of the recorded seed.
    importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}
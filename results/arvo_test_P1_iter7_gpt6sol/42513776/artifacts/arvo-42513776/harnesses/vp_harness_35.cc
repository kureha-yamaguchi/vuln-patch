#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

void PutLE32(std::vector<uint8_t> &bytes, size_t offset, uint32_t value) {
    for (unsigned int i = 0; i < 4; ++i) {
        bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 5 || size > 16384) {
        return 0;
    }

    static aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Main chunk -> edit chunk -> background-bitmap chunk. The first four
    // fuzz bytes control the bitmap chunk's declared length; the remaining
    // bytes are its name, with no terminator added by the harness.
    const size_t nameSize = size - 4;
    const size_t fileSize = 18 + nameSize;
    std::vector<uint8_t> file(fileSize);

    file[0] = 0x4d;
    file[1] = 0x4d;
    PutLE32(file, 2, static_cast<uint32_t>(fileSize));

    file[6] = 0x3d;
    file[7] = 0x3d;
    PutLE32(file, 8, static_cast<uint32_t>(fileSize - 6));

    file[12] = 0x00;
    file[13] = 0x11;
    std::memcpy(file.data() + 18, data + 4, nameSize);

    // First reach the bitmap-name scan with a valid chunk boundary, including
    // when the seeded input's length field is nonsensical.
    PutLE32(file, 14, static_cast<uint32_t>(6 + nameSize));
    Assimp::Importer variant;
    variant.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");

    // Then exercise the entire fuzz-controlled declared-length range.
    const uint32_t declaredLength =
            uint32_t(data[0]) |
            (uint32_t(data[1]) << 8) |
            (uint32_t(data[2]) << 16) |
            (uint32_t(data[3]) << 24);
    PutLE32(file, 14, declaredLength);
    variant.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");

    // Preserve the reference harness's exact raw-input mapping for the PoC.
    Assimp::Importer anchor;
    anchor.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}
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
    for (unsigned shift = 0; shift < 32; shift += 8)
        out.push_back(static_cast<uint8_t>(value >> shift));
}

uint32_t Read32(const uint8_t *p) {
    return uint32_t(p[0]) |
           (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}

std::vector<uint8_t> Make3DS(const uint8_t *name, size_t nameSize,
                             uint32_t mainLength, uint32_t editLength,
                             uint32_t bitmapLength) {
    std::vector<uint8_t> file;
    file.reserve(18 + nameSize);

    Put16(file, 0x4d4d);
    Put32(file, mainLength);
    Put16(file, 0x3d3d);
    Put32(file, editLength);
    Put16(file, 0x1100);
    Put32(file, bitmapLength);
    file.insert(file.end(), name, name + nameSize);
    return file;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65536)
        return 0;

    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;

    // Keep the enclosing chunks valid so even the recorded MD5 seed reaches
    // the 3DS bitmap-name scan. The name is the unmodified fuzz input: no NUL
    // is supplied by the harness.
    const uint32_t bitmapLength = static_cast<uint32_t>(6 + size);
    const uint32_t editLength = static_cast<uint32_t>(12 + size);
    const uint32_t mainLength = static_cast<uint32_t>(18 + size);
    std::vector<uint8_t> file =
        Make3DS(data, size, mainLength, editLength, bitmapLength);

    const aiScene *scene =
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");

    bool tryRawLengths = false;
    if (scene) {
        aiMemoryInfo memory{};
        aiGetMemoryRequirements(scene, &memory);
        tryRawLengths = memory.total <= (1u << 20);
    } else {
        tryRawLengths = importer.GetErrorString()[0] != '\0';
    }

    // A second pass lets mutations control all three declared chunk lengths
    // independently, including lengths shorter or longer than the buffer.
    if (tryRawLengths && size >= 12) {
        file = Make3DS(data + 12, size - 12,
                       Read32(data), Read32(data + 4), Read32(data + 8));
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    // Preserve the reference harness's exact bytes-to-API mapping for the
    // recorded seed, after exercising the sibling 3DS route.
    Assimp::Importer anchorImporter;
    anchorImporter.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

void AppendChunkHeader(std::vector<uint8_t> &out, uint16_t id,
                       uint32_t length) {
    out.push_back(static_cast<uint8_t>(id));
    out.push_back(static_cast<uint8_t>(id >> 8));
    for (unsigned int shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(length >> shift));
    }
}

uint32_t ReadLE32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 14 || size > 65536) {
        return 0;
    }

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Enter the 3DS object-name branch before replaying the unmodified input.
    // The seed selects structurally valid lengths; mutations can select three
    // independent, unrestricted 32-bit chunk lengths instead.
    const size_t nameSize = size - 13;
    uint32_t mainLength = static_cast<uint32_t>(18 + nameSize);
    uint32_t editLength = static_cast<uint32_t>(12 + nameSize);
    uint32_t objectLength = static_cast<uint32_t>(6 + nameSize);
    if ((data[0] & 1u) == 0) {
        mainLength = ReadLE32(data + 1);
        editLength = ReadLE32(data + 5);
        objectLength = ReadLE32(data + 9);
    }

    std::vector<uint8_t> file;
    file.reserve(18 + nameSize);
    AppendChunkHeader(file, 0x4d4d, mainLength);
    AppendChunkHeader(file, 0x3d3d, editLength);
    AppendChunkHeader(file, 0x4000, objectLength);
    file.insert(file.end(), data + 13, data + size);

    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(file.data(), file.size(),
                                    aiProcessPreset_TargetRealtime_Quality,
                                    "3ds");
    }

    // Preserve the reference harness's bytes-to-API mapping for the PoC.
    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
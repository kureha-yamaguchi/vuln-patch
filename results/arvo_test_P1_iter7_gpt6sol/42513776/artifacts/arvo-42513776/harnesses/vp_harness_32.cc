#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

uint32_t ReadLE32(const uint8_t *p) {
    return uint32_t(p[0]) |
           (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}

void AppendChunkHeader(std::vector<uint8_t> &out, uint16_t id,
                       uint32_t length) {
    out.push_back(uint8_t(id));
    out.push_back(uint8_t(id >> 8));
    for (unsigned int shift = 0; shift < 32; shift += 8) {
        out.push_back(uint8_t(length >> shift));
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 65536) {
        return 0;
    }

    // Keep the recorded MD5 input intact for the anchored call below. First,
    // use those same bytes as a 3DS object name, without adding a terminator.
    // The three chunk lengths are normally consistent so the seed reaches
    // ParseObjectChunk; mutations can select unrestricted 32-bit lengths.
    uint32_t mainLength = uint32_t(18 + size);
    uint32_t editLength = uint32_t(12 + size);
    uint32_t objectLength = uint32_t(6 + size);
    if (size >= 15) {
        if (data[0] & 2) mainLength = ReadLE32(data + 3);
        if (data[1] & 2) editLength = ReadLE32(data + 7);
        if (data[2] & 2) objectLength = ReadLE32(data + 11);
    }

    std::vector<uint8_t> file;
    file.reserve(18 + size);
    AppendChunkHeader(file, 0x4d4d, mainLength);
    AppendChunkHeader(file, 0x3d3d, editLength);
    AppendChunkHeader(file, 0x4000, objectLength);
    file.insert(file.end(), data, data + size);

    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
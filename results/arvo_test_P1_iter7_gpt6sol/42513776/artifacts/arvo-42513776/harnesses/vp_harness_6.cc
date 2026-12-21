#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

void Put16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void Put32(std::vector<uint8_t>& out, uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8)
        out.push_back(static_cast<uint8_t>(value >> shift));
}

uint32_t Get32(const uint8_t* data) {
    return static_cast<uint32_t>(data[0]) |
           (static_cast<uint32_t>(data[1]) << 8) |
           (static_cast<uint32_t>(data[2]) << 16) |
           (static_cast<uint32_t>(data[3]) << 24);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size == 0)
        return 0;

    aiLogStream log = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&log);

    // Keep the container small, but leave its object name unterminated unless
    // the fuzz bytes themselves supply a NUL.
    const size_t name_size = size < 4096 ? size : 4096;
    uint32_t main_length = static_cast<uint32_t>(18 + name_size);
    uint32_t edit_length = static_cast<uint32_t>(12 + name_size);
    uint32_t object_length = static_cast<uint32_t>(6 + name_size);

    // Most inputs start with usable nesting. Other selector values expose the
    // complete 32-bit range of each chunk length to mutations.
    if (size >= 13) {
        switch (data[0] & 7) {
        case 0:
            main_length = Get32(data + 1);
            edit_length = Get32(data + 5);
            object_length = Get32(data + 9);
            break;
        case 1:
            main_length = Get32(data + 1);
            break;
        case 2:
            edit_length = Get32(data + 5);
            break;
        case 3:
            object_length = Get32(data + 9);
            break;
        default:
            break;
        }
    }

    std::vector<uint8_t> file;
    file.reserve(18 + name_size);
    Put16(file, 0x4d4d); // Main chunk
    Put32(file, main_length);
    Put16(file, 0x3d3d); // Edit chunk
    Put32(file, edit_length);
    Put16(file, 0x4000); // Object block
    Put32(file, object_length);
    file.insert(file.end(), data, data + name_size);

    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    // Preserve the reference harness's exact bytes-to-API mapping for the
    // recorded MD5 input. Limit this autodetected call to incomplete MD5
    // headers so unrelated formats and post-processing cannot take over.
    if (size >= 13 &&
        std::memcmp(data, "MD5Version 10", 13) == 0 &&
        std::memchr(data, '\n', size) == nullptr &&
        std::memchr(data, '\r', size) == nullptr) {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&log);
    return 0;
}
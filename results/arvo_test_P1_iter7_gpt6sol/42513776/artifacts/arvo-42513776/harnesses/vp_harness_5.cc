#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 8192) {
        return 0;
    }

    // Three nested headers; the original fuzz bytes remain the object-name
    // payload, including any NUL or unterminated tail.
    const uint32_t object_size = static_cast<uint32_t>(6 + size);
    const uint32_t edit_size = 6 + object_size;
    const uint32_t main_size = 6 + edit_size;

    uint32_t declared_main = main_size;
    uint32_t declared_edit = edit_size;
    uint32_t declared_object = object_size;

    if (size >= 12) {
        auto read32 = [&](size_t offset) -> uint32_t {
            return uint32_t(data[offset]) |
                   (uint32_t(data[offset + 1]) << 8) |
                   (uint32_t(data[offset + 2]) << 16) |
                   (uint32_t(data[offset + 3]) << 24);
        };

        switch (data[0] & 7) {
        case 0: declared_main = read32(0); break;
        case 1: declared_edit = read32(4); break;
        case 2: declared_object = read32(8); break;
        case 3:
            declared_main = read32(0);
            declared_edit = read32(4);
            declared_object = read32(8);
            break;
        case 4:
            declared_main = data[1];
            declared_edit = data[2];
            declared_object = data[3];
            break;
        default:
            break;
        }
    }

    std::vector<uint8_t> file;
    file.reserve(18 + size);

    auto chunk_header = [&](uint16_t type, uint32_t length) {
        file.push_back(static_cast<uint8_t>(type));
        file.push_back(static_cast<uint8_t>(type >> 8));
        for (unsigned shift = 0; shift < 32; shift += 8) {
            file.push_back(static_cast<uint8_t>(length >> shift));
        }
    };

    chunk_header(0x4d4d, declared_main);
    chunk_header(0x3d3d, declared_edit);
    chunk_header(0x4000, declared_object);
    file.insert(file.end(), data, data + size);

    aiLogStream log =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&log);

    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    // Exercise the unmodified bytes directly only when they identify a 3DS
    // file. Keep the explicit hint: no format-autodetected second import.
    if (size >= 6 && data[0] == 0x4d && data[1] == 0x4d) {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(data, size, 0, "3ds");
    }

    aiDetachLogStream(&log);
    return 0;
}
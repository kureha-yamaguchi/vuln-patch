#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

struct LogSetup {
    aiLogStream stream;

    LogSetup() : stream(aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr)) {
        aiAttachLogStream(&stream);
    }

    ~LogSetup() {
        aiDetachLogStream(&stream);
    }
};

void Append16(std::vector<uint8_t> &out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void Append32(std::vector<uint8_t> &out, uint32_t value) {
    for (unsigned int shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

uint32_t Read32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65536) {
        return 0;
    }

    static LogSetup logging;

    // Start with valid enclosing lengths so the seed reaches the object-name
    // scan. Mutations can also select unrestricted, input-supplied lengths.
    uint32_t objectLength = static_cast<uint32_t>(6 + size);
    uint32_t editLength = objectLength + 6;
    uint32_t mainLength = editLength + 6;
    if (size >= 12 && data[0] == 0) {
        mainLength = Read32(data);
        editLength = Read32(data + 4);
        objectLength = Read32(data + 8);
    }

    std::vector<uint8_t> file;
    file.reserve(18 + size);
    Append16(file, 0x4d4d); // Main chunk
    Append32(file, mainLength);
    Append16(file, 0x3d3d); // Edit chunk
    Append32(file, editLength);
    Append16(file, 0x4000); // Object block
    Append32(file, objectLength);
    file.insert(file.end(), data, data + size); // Name: no added NUL

    Assimp::Importer importer;

    // Exercise the sibling object-name scan before the anchored import.
    importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");

    // Preserve the recorded seed's direct buffer mapping. No post-processing:
    // RemoveRedundantMatsProcess is unrelated to either parser scan.
    importer.ReadFileFromMemory(data, size, 0, nullptr);
    return 0;
}
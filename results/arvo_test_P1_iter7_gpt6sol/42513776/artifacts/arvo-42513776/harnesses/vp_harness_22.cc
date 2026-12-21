#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

void Append16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void Append32(std::vector<uint8_t>& out, uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size < 2) {
        return 0;
    }

    aiLogStream log = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&log);

    // MAIN3DS contains a version chunk followed by EDIT3DS. Its final
    // child has only part of a chunk header; the available header bytes
    // come directly from the fuzz input.
    const size_t headerBytes = 1 + ((data[0] ^ data[1]) % 6);
    const uint32_t editSize = static_cast<uint32_t>(6 + headerBytes);
    const uint32_t mainSize = 6 + 10 + editSize;

    std::vector<uint8_t> file;
    file.reserve(mainSize);
    Append16(file, 0x4d4d);  // MAIN3DS
    Append32(file, mainSize);
    Append16(file, 0x0002);  // M3D_VERSION
    Append32(file, 10);
    Append32(file, 3);
    Append16(file, 0x3d3d);  // EDIT3DS
    Append32(file, editSize);

    for (size_t i = 0; i < headerBytes; ++i) {
        file.push_back(data[(i + 1) % size]);
    }

    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    // Preserve the reference target's exact raw-buffer call for the
    // recorded MD5 seed. Do not send unrelated mutated formats through
    // autodetection, which can reach unrelated parsers.
    if (size >= 10 && std::memcmp(data, "MD5Version", 10) == 0) {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&log);
    return 0;
}
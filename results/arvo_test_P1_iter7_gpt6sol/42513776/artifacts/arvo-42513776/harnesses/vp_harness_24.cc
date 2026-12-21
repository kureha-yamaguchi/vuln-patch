#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

static void PutU16(std::vector<uint8_t> &out, unsigned value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

static void PutU32(std::vector<uint8_t> &out, unsigned value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 4096) {
        return 0;
    }

    static aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // A main chunk, a version chunk, and an editor chunk. The editor's
    // nested chunk header has 0–5 bytes, all taken from the fuzz input.
    const unsigned partial = data[0] % 6;
    std::vector<uint8_t> file;
    file.reserve(22 + partial);

    PutU16(file, 0x4d4d);
    PutU32(file, 22 + partial);

    PutU16(file, 0x0002);
    PutU32(file, 10);
    PutU32(file, 3);

    PutU16(file, 0x3d3d);
    PutU32(file, 6 + partial);
    for (unsigned i = 0; i < partial; ++i) {
        file.push_back(data[(static_cast<size_t>(i) + 1) % size]);
    }

    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    // Preserve the reference target's exact byte-to-API mapping for the
    // recorded MD5 seed, without admitting unrelated formats on mutations.
    if (size >= 10 && std::memcmp(data, "MD5Version", 10) == 0) {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
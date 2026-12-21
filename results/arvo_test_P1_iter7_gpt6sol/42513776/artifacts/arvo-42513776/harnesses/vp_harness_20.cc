#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <assimp/MemoryIOWrapper.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

static std::vector<uint8_t> Make3DS(const uint8_t *nested, size_t nested_size) {
    // MAIN3DS contains EDIT3DS, whose child header is supplied by the fuzzer.
    std::vector<uint8_t> file = {
        0x4d, 0x4d, 0, 0, 0, 0,
        0x3d, 0x3d, 0, 0, 0, 0
    };
    file.insert(file.end(), nested, nested + nested_size);

    const uint32_t main_size = static_cast<uint32_t>(file.size());
    const uint32_t editor_size = main_size - 6;
    for (unsigned i = 0; i != 4; ++i) {
        file[2 + i] = static_cast<uint8_t>(main_size >> (8 * i));
        file[8 + i] = static_cast<uint8_t>(editor_size >> (8 * i));
    }
    return file;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 7 || size > 4096) {
        return 0;
    }

    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // The selected child header has one to five bytes: ReadChunk must not
    // assume its two-byte flag and four-byte size are both present.
    const size_t partial_size = 1 + (data[0] % 5);
    const std::vector<uint8_t> partial =
        Make3DS(data + 1, partial_size);
    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(partial.data(), partial.size(), 0, "3ds");
    }

    // Exercise the public filename entry point against an in-memory 3DS file.
    // Here all six child-header bytes, including the unmodified four-byte
    // declared length, are controlled by the fuzzer.
    const std::vector<uint8_t> complete = Make3DS(data + 1, size - 1);
    {
        Assimp::Importer importer;
        importer.SetIOHandler(new Assimp::MemoryIOSystem(
            complete.data(), complete.size(), nullptr));
        importer.ReadFile(
            std::string(AI_MEMORYIO_MAGIC_FILENAME) + ".3ds", 0);
    }

    // Preserve the reference target's byte-for-byte mapping for the PoC.
    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
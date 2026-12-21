#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <assimp/MemoryIOWrapper.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // A complete main chunk and editor chunk lead to a nested chunk whose
    // header contains zero to seven unmodified fuzz bytes. In particular,
    // lengths of one through five leave that header incomplete.
    const size_t requested = size ? (data[0] & 7u) : 0;
    const size_t available = size ? size - 1 : 0;
    const size_t fragment = requested < available ? requested : available;

    uint8_t file[12 + 7] = {};
    const uint32_t mainLength = static_cast<uint32_t>(12 + fragment);
    const uint32_t editorLength = static_cast<uint32_t>(6 + fragment);

    file[0] = 0x4d;
    file[1] = 0x4d;
    file[6] = 0x3d;
    file[7] = 0x3d;
    for (unsigned int i = 0; i < 4; ++i) {
        file[2 + i] = static_cast<uint8_t>(mainLength >> (8 * i));
        file[8 + i] = static_cast<uint8_t>(editorLength >> (8 * i));
    }
    if (fragment) {
        std::memcpy(file + 12, data + 1, fragment);
    }

    // Use the public ReadFile entry point with an in-memory IO system so
    // the deliberately incomplete header is parsed as 3DS, not autodetected
    // as another format.
    {
        Assimp::Importer importer;
        importer.SetIOHandler(
                new Assimp::MemoryIOSystem(file, 12 + fragment, nullptr));
        const std::string name =
                std::string(AI_MEMORYIO_MAGIC_FILENAME) + ".3ds";
        importer.ReadFile(name, 0);
    }

    // Preserve the reference harness's exact byte-to-API mapping for the
    // recorded MD5 seed. Restrict this format-agnostic call to MD5-looking
    // inputs so mutations do not wander into unrelated parsers.
    if (size >= 10 && std::memcmp(data, "MD5Version", 10) == 0) {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
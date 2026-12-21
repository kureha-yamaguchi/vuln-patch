#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream log = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&log);

    if (size >= 6) {
        // Main chunk, version chunk, and editor chunk are complete. The
        // editor's child has only 1–5 fuzz-controlled header bytes.
        const size_t partial = 1 + (data[size - 1] % 5);
        const size_t total = 22 + partial;
        uint8_t file[27] = {};

        file[0] = 0x4d;
        file[1] = 0x4d;
        file[2] = static_cast<uint8_t>(total);

        file[6] = 0x02;  // Version chunk.
        file[8] = 0x0a;
        file[12] = 0x03; // Version 3.

        file[16] = 0x3d; // Editor chunk.
        file[17] = 0x3d;
        file[18] = static_cast<uint8_t>(6 + partial);

        std::memcpy(file + 22, data + size - 1 - partial, partial);

        Assimp::Importer importer;
        importer.ReadFileFromMemory(file, total, 0, "3ds");
    }

    // Preserve the reference harness's mapping for the recorded PoC.
    if (size != 0) {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&log);
    return 0;
}
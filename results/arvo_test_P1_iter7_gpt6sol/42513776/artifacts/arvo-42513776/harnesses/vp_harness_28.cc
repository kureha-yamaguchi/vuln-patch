#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Make a camera file with a valid version line. The fuzz bytes control
    // the command-line text, its termination, and everything after it.
    std::string camera("MD5Version 10\n");
    camera.append(reinterpret_cast<const char *>(data), size);

    Assimp::Importer importer;
    importer.ReadFileFromMemory(camera.data(), camera.size(), 0, "md5camera");

    // Preserve the reference target's exact mapping of the recorded PoC.
    importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    return 0;
}
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65536) {
        return 0;
    }

    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    {
        Assimp::Importer importer;

        // Preserve the seed's exact bytes and length, but select the camera route.
        importer.ReadFileFromMemory(data, size, 0, "md5camera");

        // Supply a complete version line. The fuzz bytes control the command
        // line, its termination, and any following sections.
        std::string camera("MD5Version 10\n");
        camera.append(reinterpret_cast<const char *>(data), size);
        importer.ReadFileFromMemory(camera.data(), camera.size(), 0,
                                    "md5camera");

        // Also let the first fuzz byte control the version-line boundary.
        std::string boundary("MD5Version 10");
        boundary.push_back(static_cast<char>(data[0]));
        boundary.append(reinterpret_cast<const char *>(data + 1), size - 1);
        importer.ReadFileFromMemory(boundary.data(), boundary.size(), 0,
                                    "md5camera");
    }

    aiDetachLogStream(&stream);
    return 0;
}
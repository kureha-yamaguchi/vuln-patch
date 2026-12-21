#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20)) {
        return 0;
    }

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;

    // Preserve the seed's exact buffer and length, but select the animation
    // loader rather than the mesh loader used by the recorded crash.
    importer.ReadFileFromMemory(data, size, 0, "md5anim");

    if (size >= 14) {
        // Keep the animation header recognizable while allowing the input to
        // control a version-line byte and the entire command-line tail,
        // including whether it has a terminator.
        std::string anim("MD5Version 10");
        anim.push_back(static_cast<char>(data[13]));
        anim += "\ncommandline ";
        anim.append(reinterpret_cast<const char *>(data + 14), size - 14);

        importer.ReadFileFromMemory(anim.data(), anim.size(), 0, "md5anim");
    }

    aiDetachLogStream(&stream);
    return 0;
}
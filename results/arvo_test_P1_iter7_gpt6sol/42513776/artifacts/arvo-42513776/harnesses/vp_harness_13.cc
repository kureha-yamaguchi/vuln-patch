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

    static aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;

    // Exercise AC3D token separation before the recorded input reaches its
    // original MD5 route. Neither AC3D buffer adds a terminator to the file.
    if (importer.GetProgressHandler() != nullptr) {
        const char *bytes = reinterpret_cast<const char *>(data);

        std::string ac = "AC3Db\nOBJECT world\n";
        ac.append(bytes, size);
        importer.ReadFileFromMemory(ac.data(), ac.size(), 0, "ac");

        std::string ac_kids = "AC3Db\nOBJECT world\nkids ";
        ac_kids.append(bytes, size);
        importer.ReadFileFromMemory(ac_kids.data(), ac_kids.size(), 0, "ac");
    }

    // Preserve the reference target's exact bytes-to-API mapping for the
    // recorded seed, after the distinct AC3D route has run.
    importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}
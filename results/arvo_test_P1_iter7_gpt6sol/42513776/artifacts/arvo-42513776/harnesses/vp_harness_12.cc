#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Exercise AC3D token separation first. The fuzz bytes are the entire
    // remainder of the file, including any whitespace or unterminated token.
    std::string acInput("AC3Db\nOBJECT world\n");
    if (size != 0) {
        acInput.append(reinterpret_cast<const char *>(data), size);
    }
    {
        Assimp::Importer acImporter;
        acImporter.ReadFileFromMemory(acInput.data(), acInput.size(), 0, "ac");
    }

    // Preserve the reference harness's raw-byte mapping for the recorded seed.
    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
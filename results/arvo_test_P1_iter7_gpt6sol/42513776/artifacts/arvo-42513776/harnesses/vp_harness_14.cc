#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Create a fresh stream for this invocation. A predefined stream must not
    // be reattached after aiDetachLogStream has released its backing state.
    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Exercise AC3D token separation before the anchored MD5 import. The
    // payload controls everything after the minimal AC3D object prefix,
    // including whitespace and whether the input ends mid-token.
    std::string ac("AC3Db\nOBJECT world\n");
    if (size != 0) {
        ac.append(reinterpret_cast<const char *>(data), size);
    }
    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(ac.data(), ac.size(), 0, "ac");
    }

    // Preserve the reference harness's exact mapping of the recorded PoC
    // bytes to the API; this call remains the MD5 anchor.
    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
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

    // Obtain a fresh stream for this invocation. Detaching a cached
    // predefined stream would leave a dangling callback for later inputs.
    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Exercise AC3D token separation before the original input can reach
    // the MD5 parser. The fuzz bytes remain unmodified at the end of the
    // kids field, including any whitespace or truncated token.
    std::string ac("AC3Db\nOBJECT world\nkids ");
    ac.append(reinterpret_cast<const char *>(data), size);
    {
        Assimp::Importer importer;
        if (importer.GetProgressHandler() != nullptr) {
            importer.ReadFileFromMemory(ac.data(), ac.size(), 0, "ac");
        }
    }

    // Preserve the seed's direct bytes-to-memory mapping. No post-processing
    // is needed to exercise either parser's end-of-input scan.
    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(data, size, 0, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
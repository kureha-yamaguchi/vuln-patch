#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > (1u << 20)) {
        return 0;
    }

    // Obtain a fresh stream for this invocation. Detaching it below must not
    // leave a cached stream that a later invocation could reattach.
    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;
    if (importer.GetProgressHandler() != nullptr) {
        // Put a fuzz-controlled whitespace run at EOF where the AC3D parser
        // expects the next token after "kids".
        static const char whitespace[] = {' ', '\t', '\r', '\n'};
        const char separator = whitespace[size > 1 ? (data[1] & 3) : 0];

        std::string ac("AC3Db\nOBJECT world\nkids ");
        ac.append(static_cast<size_t>(data[0]), separator);
        importer.ReadFileFromMemory(ac.data(), ac.size(), 0, "ac");

        // Also let mutations supply the token-separation tail verbatim.
        std::string acRaw("AC3Db\nOBJECT world\n");
        acRaw.append(reinterpret_cast<const char *>(data), size);
        importer.ReadFileFromMemory(acRaw.data(), acRaw.size(), 0, "ac");

        // Preserve the recorded seed's direct bytes-to-buffer mapping, while
        // restricting this call to MD5-shaped inputs and disabling unrelated
        // post-processing and format probing.
        if (size >= 13 && std::memcmp(data, "MD5Version 10", 13) == 0) {
            importer.ReadFileFromMemory(data, size, 0, "md5mesh");
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}
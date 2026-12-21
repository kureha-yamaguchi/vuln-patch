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

    // Create a fresh stream for each invocation: detaching frees its state.
    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    const char *bytes = reinterpret_cast<const char *>(data);

    // Leave the AC3D token stream unterminated so mutations control the
    // whitespace, line endings, tokens, and EOF seen after OBJECT world.
    {
        std::string ac = "AC3Db\nOBJECT world\n";
        ac.append(bytes, size);
        Assimp::Importer importer;
        importer.ReadFileFromMemory(ac.data(), ac.size(), 0, "ac");
    }

    // Exercise token separation after a recognized AC3D directive as well.
    {
        std::string ac = "AC3Db\nOBJECT world\nkids ";
        ac.append(bytes, size);
        Assimp::Importer importer;
        importer.ReadFileFromMemory(ac.data(), ac.size(), 0, "ac");
    }

    // Give the same fuzz input a valid AC3D route into post-processing.
    // Hex digits keep the name syntactically valid; the raw routes above
    // retain every fuzz byte, including unterminated whitespace tails.
    {
        static const char hex[] = "0123456789abcdef";
        std::string ac = "AC3Db\nOBJECT world\nname \"";
        for (size_t i = 0; i < size && i < 16; ++i) {
            ac += hex[data[i] >> 4];
            ac += hex[data[i] & 15];
        }
        ac += "\"\nkids 0\n";

        Assimp::Importer importer;
        if (importer.ReadFileFromMemory(ac.data(), ac.size(), 0, "ac")) {
            importer.ApplyPostProcessing(aiProcess_ValidateDataStructure);
        }
    }

    // Preserve the reference harness's byte-for-byte mapping for the
    // recorded seed, after the AC3D routes have run.
    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
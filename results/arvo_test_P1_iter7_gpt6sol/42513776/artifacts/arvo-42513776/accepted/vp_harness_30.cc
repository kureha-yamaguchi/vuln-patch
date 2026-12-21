#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <assimp/ParsingUtils.h>
#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Keep the version and command-line lines complete. Everything after them
    // is supplied by the fuzzer as MD5 section text.
    const std::string header = "MD5Version 10\ncommandline \"\"\n";
    std::string section(reinterpret_cast<const char *>(data), size);

    std::string terminated = header + section;
    if (size != 0 &&
            !Assimp::IsLineEnd(static_cast<char>(data[size - 1]))) {
        terminated.push_back('\n');
    }

    // Also test EOF immediately after the last non-whitespace section byte.
    size_t truncatedSize = size;
    while (truncatedSize != 0 &&
            Assimp::IsSpaceOrNewLine(
                    static_cast<char>(data[truncatedSize - 1]))) {
        --truncatedSize;
    }
    std::string truncated = header;
    truncated.append(reinterpret_cast<const char *>(data), truncatedSize);

    Assimp::Importer sectionImporter;
    sectionImporter.ReadFileFromMemory(
            terminated.data(), terminated.size(), 0, "md5mesh");
    sectionImporter.ReadFileFromMemory(
            truncated.data(), truncated.size(), 0, "md5mesh");

    // Preserve the reference target's exact bytes-to-API mapping for the
    // recorded PoC, after exercising the complete-header section route.
    Assimp::Importer anchorImporter;
    anchorImporter.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <climits>
#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static constexpr char kHeader[] = "MD5Version 10\ncommandline \"\"\n";
    constexpr size_t kHeaderSize = sizeof(kHeader) - 1;

    if (size == 0 || size > static_cast<size_t>(UINT_MAX) - kHeaderSize) {
        return 0;
    }

    // Keep the header complete; let every fuzz byte control the section
    // that follows it, including its name, delimiters, and point of EOF.
    std::string md5mesh(kHeader, kHeaderSize);
    md5mesh.append(reinterpret_cast<const char *>(data), size);

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Exercise a separate public entry point on the truncated-section route.
    const aiScene *cScene = aiImportFileFromMemoryWithProperties(
            md5mesh.data(), static_cast<unsigned int>(md5mesh.size()),
            0, "md5mesh", nullptr);
    if (cScene != nullptr) {
        aiReleaseImport(cScene);
    }

    Assimp::Importer importer;
    importer.ReadFileFromMemory(md5mesh.data(), md5mesh.size(), 0, "md5mesh");

    // Preserve the reference target's unmodified bytes-to-API mapping as
    // the final call, so the recorded PoC remains an anchor.
    importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}
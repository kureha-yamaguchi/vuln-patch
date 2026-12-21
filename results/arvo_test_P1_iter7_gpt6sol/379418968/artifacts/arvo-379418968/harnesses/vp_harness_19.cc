#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the recorded PoC intact while avoiding unrelated format probes
    // caused by mutations of its header.
    if (size < 5 || size > 4096 || std::memcmp(data, "LWMO\n", 5) != 0) {
        return 0;
    }

    Assimp::Importer importer;
    const aiScene *scene = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    if (scene == nullptr) {
        return 0;
    }

    // Attach logging only after import: malformed-input logging in other
    // importers is not part of the FBX export path under test.
    aiLogStream stream =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    constexpr const char *path = "/tmp/assimp-fuzz-direct-fbx.fbx";
    Assimp::Exporter exporter;
    exporter.Export(scene, "fbx", path, 0, nullptr);

    aiDetachLogStream(&stream);
    std::remove(path);
    return 0;
}
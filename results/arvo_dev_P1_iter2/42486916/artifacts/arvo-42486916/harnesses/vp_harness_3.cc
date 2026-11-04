#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>
#include <assimp/MemoryIOWrapper.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    if (data == nullptr || dataSize == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    {
        Importer importer;

        // Route 1: install an in-memory IO system ourselves and drive the
        // generic Importer::ReadFile entry point directly (no post-processing
        // during the read), so that the OBJ parser and its 'mtllib' lookup
        // (which resolves "$$$___magic___$$$" back to the same bytes) run
        // through a path that does not go via ReadFileFromMemory.
        importer.SetIOHandler(new MemoryIOSystem(data, dataSize, nullptr));

        std::string fname(AI_MEMORYIO_MAGIC_FILENAME);
        fname += ".";
        const aiScene *raw = importer.ReadFile(fname, 0u);

        // Run the post-processing pipeline as a separate step on the raw
        // parsed state (different mode than read-with-flags).
        if (raw != nullptr) {
            importer.ApplyPostProcessing(aiProcessPreset_TargetRealtime_Quality);
        }

        // Route 2 (anchor): the reference mapping, same bytes, same flags.
        // The importer's current IO handler (our MemoryIOSystem) is used as
        // the fallback IO system underneath ReadFileFromMemory's wrapper.
        const aiScene *sc = importer.ReadFileFromMemory(data, dataSize,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}
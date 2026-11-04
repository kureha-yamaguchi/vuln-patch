#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    // Keep the reference harness's byte-to-API mapping exactly so the PoC seed
    // still parses into the same scene.
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // NEW ROUTE: export via the ASCII FBX exporter ("fbxa").
    // This drives the same parsed scene through FBXExporter::ExportAscii,
    // which calls WriteAsciiSectionHeader (an uncovered function) and reaches
    // WriteObjects along a DIFFERENT entry path than the binary exporter used
    // by every accepted harness (which uses "fbx" -> ExportBinary).
    Exporter exporter;
    const aiExportDataBlob *blob = exporter.ExportToBlob(sc, "fbxa");
    (void)blob;

    aiDetachLogStream(&stream);
    return 0;
}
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

// Route into the FBX exporter region through the ASCII FBX exporter
// ("fbxa") rather than the binary one ("fbx"). This drives the same
// imported scene into FBXExporter::ExportAscii -> WriteAllNodes ->
// WriteObjects, exercising WriteAsciiSectionHeader and the ASCII
// property-node writing path that the binary route never touches.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    // Keep the reference harness's byte-to-API mapping exactly so the
    // recorded PoC remains a valid seed.
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    Exporter exporter;

    // New route: ASCII FBX export. This reaches the same WriteObjects()
    // region but through FBXExporter::ExportAscii and the ASCII-only
    // helpers (WriteAsciiSectionHeader, ASCII WritePropertyNode).
    const aiExportDataBlob *blobA = exporter.ExportToBlob(sc, "fbxa");
    (void)blobA;

    aiDetachLogStream(&stream);
    return 0;
}
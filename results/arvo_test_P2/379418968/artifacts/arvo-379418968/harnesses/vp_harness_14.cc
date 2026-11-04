#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Keep the reference harness's byte-to-API mapping for the PoC EXACTLY:
    // the full (data,dataSize) buffer is handed to ReadFileFromMemory with the
    // same processing preset, so the recorded PoC remains a valid seed.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, dataSize,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    Exporter exporter;

    // NEW ROUTE: drive the same parsed scene through the ASCII FBX exporter
    // first. "fbxa" reaches FBXExporter::ExportAscii -> WriteAllNodes ->
    // WriteAsciiSectionHeader -> WriteObjects, a path the binary-only
    // reference harness never takes. The out-of-bounds read in WriteObjects
    // (polygon_data indexing f.mIndices into vertex_indices) is reachable
    // along this path too, and the fix did not harden it.
    {
        const aiExportDataBlob *blobA = exporter.ExportToBlob(sc, "fbxa");
        (void)blobA;
    }

    // Also exercise the binary path (the anchor the PoC was shaped for),
    // so that on the fixed build execution continues to vary and the fuzzer
    // can explore mutations through both exporters.
    {
        const aiExportDataBlob *blobB = exporter.ExportToBlob(sc, "fbx");
        (void)blobB;
    }

    aiDetachLogStream(&stream);
    return 0;
}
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

// Simple in-memory IOSystem substitute via Exporter::Export to a path is not
// available without a real filesystem, so we use ExportToBlob which internally
// drives ExportScene*/ExportBinary/ExportAscii on a MemoryIOSystem.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // 1) Import the scene using the same byte->API mapping as the reference
    //    harness (raw data/size, no re-encoding) so the recorded PoC remains a
    //    valid seed.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // 2) NEW ROUTE: drive the same parsed scene into WriteObjects through the
    //    ASCII FBX exporter path ("fbxa") *before* the binary path. The ASCII
    //    path sets binary=false and reaches WriteObjects via ExportAscii ->
    //    WriteAllNodes -> WriteAsciiSectionHeader -> WriteObjects, a distinct
    //    entry path into the same vulnerable region that the binary-only
    //    reference harness never exercises.
    {
        Exporter exporterAscii;
        // "fbxa" is the registered id for the ASCII FBX exporter in assimp.
        exporterAscii.ExportToBlob(sc, "fbxa");
    }

    // 3) ANCHOR: reproduce the original route through the binary FBX exporter
    //    ("fbx" -> ExportBinary -> WriteAllNodes -> WriteObjects). On the fixed
    //    build this returns and the fuzzer continues exploring; on the
    //    vulnerable build either path can trip the heap-buffer-overflow in
    //    WriteObjects' polygon index handling.
    {
        Exporter exporterBinary;
        exporterBinary.ExportToBlob(sc, "fbx");
    }

    aiDetachLogStream(&stream);
    return 0;
}
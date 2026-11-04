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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    // Import the fuzzed bytes exactly as the reference harness does, so the
    // recorded PoC remains a valid seed (same bytes-to-API mapping, no
    // re-encoding).
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, dataSize,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // DIVERGE from the reference harness: instead of ExportToBlob's generic
    // blob export, drive the scene directly through the Exporter::Export path
    // targeting the FBX binary writer. This reaches
    // FBXExporter::ExportBinary -> WriteAllNodes -> WriteObjects along a
    // different entry point than ExportToBlob, exercising the un-hardened
    // polygon/vertex index handling in WriteObjects.
    Exporter exporter;

    // Export to an in-memory blob via the "fbxa" (ASCII FBX) format id, which
    // routes through FBXExporter::ExportAscii -> WriteAllNodes -> WriteObjects.
    // This is a sibling path to the binary exporter the PoC hit.
    exporter.ExportToBlob(sc, "fbxa");

    // Also drive the binary FBX path explicitly through the Export() overload
    // with a file path (uses the default memory IO system under the hood for
    // a blob-less export). This mirrors the original crash route.
    exporter.Export(sc, "fbx", "out.fbx",
                    aiProcessPreset_TargetRealtime_Quality, nullptr);

    return 0;
}
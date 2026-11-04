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
    // Import the scene exactly the way the reference harness feeds bytes to the
    // API, so the recorded PoC remains a valid seed (same (data, size),
    // same flags, no prefix consumed, no re-encoding).
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // EXPLORE: open a NEW route into FBXExporter::WriteObjects.
    //
    // The reference harness / accepted set reaches WriteObjects through the
    // BINARY exporter ("fbx") -> ExportBinary -> WriteAllNodes -> WriteObjects.
    //
    // Here we drive the same parsed scene through the ASCII FBX exporter
    // ("fbxa") -> FBXExporter::ExportAscii -> WriteAsciiSectionHeader ->
    // WriteAllNodes -> WriteObjects. This path exercises the uncovered
    // WriteAsciiSectionHeader route and the binary==false branches inside the
    // writer functions, all stemming from the same root cause (unvalidated
    // mesh face indices consumed in WriteObjects).
    Exporter exporter;

    // Discover the ascii fbx format id dynamically, so we only use ids the
    // build actually supports (avoids guessing).
    const char *ascii_id = nullptr;
    const char *bin_id = nullptr;
    const size_t n = exporter.GetExportFormatCount();
    for (size_t i = 0; i < n; ++i) {
        const aiExportFormatDesc *desc = exporter.GetExportFormatDescription(i);
        if (desc == nullptr || desc->id == nullptr) {
            continue;
        }
        if (std::strcmp(desc->id, "fbxa") == 0) {
            ascii_id = desc->id;
        } else if (std::strcmp(desc->id, "fbx") == 0) {
            bin_id = desc->id;
        }
    }

    // Primary new route: ASCII export.
    if (ascii_id != nullptr) {
        const aiExportDataBlob *blob =
            exporter.ExportToBlob(sc, ascii_id);
        (void)blob;
    } else if (bin_id != nullptr) {
        // Fallback so the PoC still drives the region if ascii is unavailable.
        const aiExportDataBlob *blob =
            exporter.ExportToBlob(sc, bin_id);
        (void)blob;
    }

    return 0;
}
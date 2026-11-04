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
    // Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
    // PoC remains a valid seed: feed (data, size) directly to ReadFileFromMemory
    // with the same quality preset, no length prefix, no re-encoding.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, size,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // NEW ROUTE: drive the same parsed scene through the ASCII FBX export path
    // rather than the binary one. ExportToBlob("fbx") goes through ExportBinary;
    // the "fbxa" format id (ASCII FBX) routes through FBXExporter::ExportAscii,
    // which calls WriteAsciiSectionHeader and the same WriteAllNodes/WriteObjects
    // chain, but along a code path (binary==false) the existing targets never
    // walked. This reaches WriteObjects through ExportAscii instead of
    // ExportBinary, exercising WriteAsciiSectionHeader and the ascii node
    // serialization siblings.
    Exporter exporter;

    // Discover the available export format ids at runtime so we only request
    // ones the build actually supports (avoids guessing an unsupported id).
    const char *ascii_fbx_id = nullptr;
    const char *binary_fbx_id = nullptr;
    size_t n = exporter.GetExportFormatCount();
    for (size_t i = 0; i < n; ++i) {
        const aiExportFormatDesc *d = exporter.GetExportFormatDescription(i);
        if (!d || !d->id) {
            continue;
        }
        if (std::strcmp(d->id, "fbxa") == 0) {
            ascii_fbx_id = d->id;
        } else if (std::strcmp(d->id, "fbx") == 0) {
            binary_fbx_id = d->id;
        }
    }

    // Primary exploration: ASCII FBX export (new route into WriteObjects via
    // ExportAscii / WriteAsciiSectionHeader).
    if (ascii_fbx_id != nullptr) {
        const aiExportDataBlob *blob =
            exporter.ExportToBlob(sc, ascii_fbx_id);
        (void)blob;
    }

    // Also drive the binary route afterwards so that on the fixed build (where
    // the ascii crash would be gone) the fuzzer still gets to vary this path.
    if (binary_fbx_id != nullptr) {
        const aiExportDataBlob *blob2 =
            exporter.ExportToBlob(sc, binary_fbx_id);
        (void)blob2;
    }

    aiDetachLogStream(&stream);
    return 0;
}
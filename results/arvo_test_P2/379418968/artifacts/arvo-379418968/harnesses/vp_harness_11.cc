#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// New route into the FBX exporter region:
//   - import the fuzzed bytes exactly as the reference harness does
//     (same ReadFileFromMemory call, same flags, same no-length-prefix mapping),
//     so the recorded PoC remains a valid seed and reaches WriteObjects;
//   - but reach the exporter through the C API aiExportSceneToFile + a real
//     IOSystem-backed file export (ExportBinary's pIOSystem->Open path) using
//     the "fbxa" (ASCII) format id as well, driving FBXExporter::ExportAscii and
//     FBXExporter::WriteAsciiSectionHeader — functions no accepted harness calls.
//
// aiExportSceneToFile / aiExportScene are public C entry points not used by any
// accepted harness, and the ASCII format drives a different ExportBinary vs
// ExportAscii branch into WriteAllNodes -> WriteObjects.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Route 1: ASCII FBX export via the public C API aiExportSceneToFile.
    // This drives FBXExporter::ExportAscii -> WriteAllNodes -> WriteObjects,
    // a different entry/branch than the ExportToBlob binary path.
    aiExportSceneToFile(sc, "fbxa", "/dev/null",
                        aiProcessPreset_TargetRealtime_Quality);

    // Route 2: ASCII FBX export to blob via the public C API aiExportSceneToBlob
    // with the ASCII format id, again exercising the ExportAscii branch and the
    // WriteAsciiSectionHeader helper.
    const aiExportDataBlob *blob =
        aiExportSceneToBlob(sc, "fbxa", aiProcessPreset_TargetRealtime_Quality);
    if (blob != nullptr) {
        aiReleaseExportBlob(blob);
    }

    return 0;
}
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
#include <string>

using namespace Assimp;

// New route into FBXExporter::WriteObjects:
//   instead of the binary ExportToBlob("fbx") path the earlier harnesses use,
//   we drive the ASCII FBX exporter ("fbxa"), which reaches
//   FBXExporter::ExportAscii -> WriteAsciiSectionHeader -> WriteAllNodes ->
//   WriteObjects. That is a sibling entry path into the same region that the
//   patch (binary ExportBinary path) did not harden, exercising the same
//   mesh/face/vertex-index bug through a different serializer.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Keep the reference harness's bytes-to-API mapping for the main input:
    // feed (data, size) straight into ReadFileFromMemory, no re-encoding.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality | aiProcess_ValidateDataStructure,
        nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    Exporter exporter;

    // Discover which export format ids exist, so we can select the ASCII FBX
    // exporter by scanning descriptions rather than guessing a magic id.
    // This exercises GetExportFormatCount / GetExportFormatDescription and
    // picks a different format than the already-covered binary "fbx".
    const char *asciiId = nullptr;
    const char *binaryId = nullptr;
    const size_t nFormats = exporter.GetExportFormatCount();
    for (size_t i = 0; i < nFormats; ++i) {
        const aiExportFormatDesc *desc = exporter.GetExportFormatDescription(i);
        if (desc == nullptr || desc->id == nullptr) {
            continue;
        }
        if (std::strcmp(desc->id, "fbxa") == 0) {
            asciiId = desc->id;
        } else if (std::strcmp(desc->id, "fbx") == 0) {
            binaryId = desc->id;
        }
    }

    // Primary NEW route: ASCII FBX export to a file path (default IOSystem).
    // ExportAscii -> WriteAsciiSectionHeader -> WriteObjects.
    if (asciiId != nullptr) {
        exporter.Export(sc, asciiId, "/tmp/fuzz_out.fbx",
                        aiProcess_ValidateDataStructure, nullptr);
    } else if (binaryId != nullptr) {
        // Fallback: at least drive the region through the file-writing
        // Export() overload (not ExportToBlob) if the ascii id is unavailable.
        exporter.Export(sc, binaryId, "/tmp/fuzz_out.fbx",
                        aiProcess_ValidateDataStructure, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
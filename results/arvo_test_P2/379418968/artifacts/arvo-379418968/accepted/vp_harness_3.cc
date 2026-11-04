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

    // Same byte-to-API mapping as the reference harness.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, dataSize,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    Exporter exporter;

    // Enumerate export formats (sibling public API), make sure fbx is known.
    size_t nFormats = exporter.GetExportFormatCount();
    for (size_t i = 0; i < nFormats; ++i) {
        const aiExportFormatDesc *d = exporter.GetExportFormatDescription(i);
        (void)d;
    }

    // New route: drive the FBX exporter with explicit ExportProperties so the
    // non-joining vertex path in WriteObjects (bJoinIdenticalVertices=false)
    // is exercised, as opposed to the default joining path.
    {
        ExportProperties props;
        props.SetPropertyBool("bJoinIdenticalVertices", false);
        const aiExportDataBlob *blob = exporter.ExportToBlob(sc, "fbx", 0u, &props);
        if (blob) {
            const aiExportDataBlob *cur = exporter.GetBlob();
            (void)cur;
        } else {
            const char *err = exporter.GetErrorString();
            (void)err;
        }
        exporter.FreeBlob();
    }

    // Default (joining) path, identical to the reference harness behaviour.
    exporter.ExportToBlob(sc, "fbx");
    exporter.FreeBlob();

    // ASCII flavour with explicit joining enabled.
    {
        ExportProperties props;
        props.SetPropertyBool("bJoinIdenticalVertices", true);
        exporter.ExportToBlob(sc, "fbxa", 0u, &props);
        exporter.FreeBlob();
    }

    aiDetachLogStream(&stream);
    return 0;
}
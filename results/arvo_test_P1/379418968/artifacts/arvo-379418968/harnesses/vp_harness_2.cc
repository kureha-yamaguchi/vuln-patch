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

// Root cause under study: FBXExporter::WriteObjects indexes the per-mesh
// vertex_indices vector with raw face indices (f.mIndices[...]). It assumes
// every face index is < mNumVertices, and that mNumIndices >= 1. The PoC
// violates that assumption on the binary route (ExportBinary).
//
// This harness opens a different route into the same code: the ASCII
// exporter (ExportAscii -> WriteAsciiSectionHeader -> WriteAllNodes ->
// WriteObjects), selected by format id "fbxa". It also flips the
// bJoinIdenticalVertices export property, so the non-joining branch
// (resize + iota) gets exercised against the same malformed faces.
// Only after those does it run the original binary export.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, dataSize,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Derive an option choice from the input without re-encoding it.
    const bool joinVertices = dataSize > 0 ? ((data[dataSize - 1] & 1) != 0) : true;

    ExportProperties props;
    props.SetPropertyBool("bJoinIdenticalVertices", joinVertices);

    {
        // New route #1: ASCII FBX export, with the input-chosen join mode.
        Exporter exporterAscii;
        const aiExportDataBlob *blobA = exporterAscii.ExportToBlob(sc, "fbxa", 0u, &props);
        (void)blobA;
    }

    {
        // New route #2: ASCII FBX export with the opposite join mode, so the
        // fuzzer sees both branches of WriteObjects' vertex handling.
        ExportProperties propsOther;
        propsOther.SetPropertyBool("bJoinIdenticalVertices", !joinVertices);
        Exporter exporterAscii2;
        const aiExportDataBlob *blobA2 = exporterAscii2.ExportToBlob(sc, "fbxa", 0u, &propsOther);
        (void)blobA2;
    }

    {
        // Binary export with the non-default property set.
        Exporter exporterBinProps;
        const aiExportDataBlob *blobBP = exporterBinProps.ExportToBlob(sc, "fbx", 0u, &props);
        (void)blobBP;
    }

    // Anchor: the original binary export with default properties.
    Exporter exporter;
    exporter.ExportToBlob(sc, "fbx");

    aiDetachLogStream(&stream);
    return 0;
}
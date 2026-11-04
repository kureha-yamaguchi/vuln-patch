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

// Route into the same crash region (FBXExporter::WriteObjects) but through the
// ASCII FBX exporter path (FBXExporter::ExportAscii -> WriteAllNodes ->
// WriteAsciiSectionHeader -> WriteObjects) instead of the binary path that the
// existing harnesses already walk via ExportToBlob(sc, "fbx").
//
// The root cause is in WriteObjects: for each face it reads
//   vertex_indices[f.mIndices[pvi]]
// assuming every face index is < m->mNumVertices (the size of vertex_indices).
// A mesh whose faces reference out-of-range vertices overflows that vector.
// ExportAscii reaches the identical code, so the same malformed scene triggers
// the same underlying bug along a different, un-fuzzed entry path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Keep the reference harness's exact bytes-to-API mapping: raw (data,size)
    // straight into ReadFileFromMemory, no re-encoding, no length prefix.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Open a NEW route into WriteObjects: the ASCII FBX exporter.
    // "fbxa" is the ASCII FBX format id, which dispatches through
    // FBXExporter::ExportAscii rather than ExportBinary. This drives the same
    // parsed (possibly malformed) scene into the vulnerable WriteObjects loop
    // via WriteAsciiSectionHeader / WriteAllNodes -- functions no accepted
    // harness has reached.
    {
        Exporter exporter;
        const aiExportDataBlob *blob =
            exporter.ExportToBlob(sc, "fbxa");
        (void)blob;
        // blob is owned by the exporter; it will be freed on destruction.
    }

    // Also exercise the string-overload Export entry point into the ASCII
    // writer, so a fixed build continues to explore this route after the
    // original crash is gone.
    {
        Exporter exporter2;
        exporter2.Export(sc, std::string("fbxa"), std::string("out.fbx"), 0u, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}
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
// vertex_indices vector with raw face indices (and with mNumIndices-1),
// assuming every face index is < mNumVertices and every face is non-empty.
//
// This harness keeps the reference bytes->API mapping (ReadFileFromMemory
// on the raw buffer). Before the anchored binary "fbx" export, it drives
// the same scene through a different route into WriteObjects:
//   - the ASCII exporter ("fbxa" -> ExportAscii -> WriteAsciiSectionHeader)
//   - with ExportProperties setting bJoinIdenticalVertices=false, which
//     takes the "do not join" branch (vertex_indices sized by resize/iota)
//     instead of the map-based dedup branch.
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

    Exporter exporter;

    // New route 1: ASCII FBX export with the non-joining vertex branch.
    {
        ExportProperties props;
        props.SetPropertyBool("bJoinIdenticalVertices", false);
        const aiExportDataBlob *blob = exporter.ExportToBlob(sc, "fbxa", 0u, &props);
        if (blob != nullptr && blob->size == 0) {
            fprintf(stderr, "[oracle:fbxa-empty] fbxa export succeeded with empty blob\n");
            std::abort();
        }
        exporter.FreeBlob();
    }

    // New route 2: binary FBX export, explicit non-joining branch.
    {
        ExportProperties props;
        props.SetPropertyBool("bJoinIdenticalVertices", false);
        const aiExportDataBlob *blob = exporter.ExportToBlob(sc, "fbx", 0u, &props);
        if (blob != nullptr && blob->size == 0) {
            fprintf(stderr, "[oracle:fbx-nojoin-empty] fbx export succeeded with empty blob\n");
            std::abort();
        }
        exporter.FreeBlob();
    }

    // Anchored call: default (joining) binary FBX export, as in the reference.
    exporter.ExportToBlob(sc, "fbx");

    aiDetachLogStream(&stream);
    return 0;
}
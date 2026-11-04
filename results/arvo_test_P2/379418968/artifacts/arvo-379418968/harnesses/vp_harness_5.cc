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

// Route: same bytes->ReadFileFromMemory mapping as the reference harness, but
// the FBX export is driven through an ExportProperties object that disables
// "bJoinIdenticalVertices". That switches WriteObjects onto its non-joining
// branch (vertex_indices sized via resize + iota) — a sibling path through the
// exact loop whose polygon_data access (vertex_indices[f.mIndices[...]]) can
// over-read when face indices exceed mNumVertices. The accepted harnesses go
// through the default-property path (join=true); this opens the other branch.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    // Keep the PoC's bytes->API mapping identical to the reference harness, but
    // add ValidateDataStructure to match the (fixed) reference target's flags.
    unsigned int flags = aiProcessPreset_TargetRealtime_Quality |
                         aiProcess_ValidateDataStructure;
    const aiScene *sc = importer.ReadFileFromMemory(data, dataSize_safe(size),
                                                    flags, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Drive the export through explicit ExportProperties, exercising the
    // non-join vertex branch of WriteObjects that the default path skips.
    {
        Exporter exporter;
        ExportProperties props;
        // AI_CONFIG_EXPORT_FBX... not guaranteed declared here; use the literal
        // key string the exporter reads: "bJoinIdenticalVertices".
        props.SetPropertyBool("bJoinIdenticalVertices", false);
        exporter.ExportToBlob(sc, "fbx", 0u, &props);
    }

    // Also drive the default (join=true) path as a second re-entrant export,
    // so mutations that break one branch still explore the other.
    {
        Exporter exporter2;
        exporter2.ExportToBlob(sc, "fbx");
    }

    aiDetachLogStream(&stream);
    return 0;
}

// Helper kept out of line only to avoid shadowing; passes size through.
static inline size_t dataSize_safe(size_t s) { return s; }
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

// Root cause: FBXExporter::WriteObjects() builds a per-mesh vertex_indices
// vector (sized to m->mNumVertices under bJoinIdenticalVertices join), then
// indexes it with f.mIndices[pvi] during PolygonVertexIndex emission without
// validating that face indices are in-range for the mesh's vertex count.
// A scene whose faces reference vertex indices >= mNumVertices overflows the
// vector read. Any import path that yields such a (face-index > vertex-count)
// mesh and then gets FBX-exported hits the same read.
//
// This first harness takes the most direct route: import the fuzzed bytes as
// a scene (exactly as the reference harness does), then drive the FBX binary
// exporter via Exporter::ExportToBlob("fbx"), which reaches
//   ExportToBlob -> Export -> ExportSceneFBX -> ExportBinary
//     -> WriteAllNodes -> WriteObjects.
//
// We also exercise the sibling "fbxa" (ASCII) route through ExportAscii,
// which shares WriteAllNodes/WriteObjects, to open a second path into the
// same unguarded indexing without re-encoding the input.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // mapping identical to the reference harness: raw bytes -> ReadFileFromMemory
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Primary route: binary FBX export (the originally crashing path).
    {
        Exporter exporter;
        exporter.ExportToBlob(sc, "fbx");
    }

    // Sibling route: ASCII FBX export shares WriteAllNodes -> WriteObjects,
    // reaching the same unvalidated vertex_indices[f.mIndices[...]] read via
    // ExportAscii instead of ExportBinary.
    {
        Exporter exporter;
        exporter.ExportToBlob(sc, "fbxa");
    }

    return 0;
}
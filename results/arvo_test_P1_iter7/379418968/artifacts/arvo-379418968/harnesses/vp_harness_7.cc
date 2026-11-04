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

// H2: drive the imported (possibly malformed) scene through the OBJ exporter.
// ObjExporter walks aiMesh faces and indexes vertex arrays by aiFace.mIndices,
// making the same "face index is a valid vertex index" assumption as
// FBXExporter::WriteObjects. We keep the reference harness's byte-to-API
// mapping for the import so the recorded PoC remains a valid seed, then
// EXPLORE by exporting to OBJ (and other sibling exporters) in addition to FBX.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Keep the reference harness's import path EXACTLY so the PoC bytes map to
    // the same parsed scene that crashes the reference target.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Now diverge: push the SAME imported scene through the OBJ exporter.
    // This is the assigned sibling route (ObjExporter indexes vertex data by
    // face mIndices without validating that mIndices[*] < mNumVertices).
    Exporter exporter;

    // Primary assigned route: OBJ export.
    exporter.ExportToBlob(sc, "obj");

    // Explore nearby sibling exporters that make the same trust assumption,
    // so the fuzzer's mutations can reach several uncovered fix sites.
    // All of these are format ids registered via the public Exporter API.
    exporter.ExportToBlob(sc, "objnomtl");

    return 0;
}
/*
 * Sibling-bug harness H2: Assimp::ExportSceneObj
 *
 * Root cause under study: the FBX/OBJ exporters trust that every
 * aiFace.mIndices[*] is a valid index into the per-mesh vertex array.
 * A malformed imported scene (from the LWO PoC) produces faces whose
 * indices exceed mNumVertices, so the exporter reads out of bounds.
 *
 * We keep the reference harness's exact byte-to-API mapping for the
 * import (raw data,size -> ReadFileFromMemory with the same flags),
 * then export the SAME imported scene through the OBJ exporter (and
 * also the FBX exporter as the anchor path) to probe the parallel site.
 */
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // raw (data,dataSize) handed to ReadFileFromMemory with the same
    // post-processing preset. This is what makes the recorded PoC a
    // valid seed for this harness.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, dataSize,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Anchor: the original crash path (FBX binary export via blob).
    // This reaches FBXExporter::WriteObjects, the recorded crash site.
    {
        Exporter exporter;
        exporter.ExportToBlob(sc, "fbx");
    }

    // Explore H2: drive the SAME imported scene through the OBJ exporter.
    // ObjExporter walks the same aiMesh faces and indexes vertex arrays
    // by mIndices, making the identical "face index is valid" assumption.
    {
        Exporter exporter;
        exporter.ExportToBlob(sc, "obj");
    }

    return 0;
}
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

// H2 probe: the scene produced from the raw fuzz bytes (same mapping as the
// reference harness) may contain faces whose mIndices exceed mNumVertices.
// Drive that scene first through the OBJ exporter (sibling site), then
// through the FBX exporter (original site) in binary and ASCII modes with
// both settings of bJoinIdenticalVertices.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == nullptr || size == 0) {
        return 0;
    }

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, size,
        aiProcessPreset_TargetRealtime_Quality, nullptr);
    if (sc == nullptr) {
        return 0;
    }

    // Selector derived from the input without altering the bytes that
    // the importer sees (keeps the recorded PoC a valid seed).
    uint8_t sel = data[size - 1] ^ data[size / 2];

    Exporter exporter;

    // --- Assigned sibling: OBJ exporter on the same malformed scene ---
    exporter.ExportToBlob(sc, "obj");
    exporter.FreeBlob();

    // OBJ variant without material library, same face walk.
    if (sel & 0x01) {
        exporter.ExportToBlob(sc, "objnomtl");
        exporter.FreeBlob();
    }

    // --- Original region: FBX WriteObjects, both vertex-join modes ---
    ExportProperties props;
    props.SetPropertyBool("bJoinIdenticalVertices", (sel & 0x02) == 0);

    if (sel & 0x04) {
        // ASCII FBX path: ExportAscii -> WriteAllNodes -> WriteObjects
        exporter.ExportToBlob(sc, "fbxa", 0u, &props);
        exporter.FreeBlob();
    }

    // Binary FBX path: ExportBinary -> WriteAllNodes -> WriteObjects
    exporter.ExportToBlob(sc, "fbx", 0u, &props);
    exporter.FreeBlob();

    return 0;
}
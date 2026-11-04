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

// H2: drive the same imported scene (LWO importer output) into the OBJ
// exporter, which walks aiMesh faces and indexes vertex arrays by mIndices.
// Keep the reference harness's exact byte-to-API mapping for the PoC so the
// recorded crasher still reaches the importer, but avoid the unrelated
// SplitLargeMeshes post-processing SEGV by using a lightweight import flag
// set that does NOT trigger that path, then export to "obj".

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    Importer importer;

    // Import the raw PoC bytes directly, exactly like the reference harness
    // turns bytes into a scene (ReadFileFromMemory of the whole buffer).
    // Use a minimal post-processing flag set: we deliberately avoid the
    // heavy TargetRealtime_Quality preset so that the unrelated
    // SplitLargeMeshesProcess_Triangle::UpdateNode null-deref during import
    // does not fire. We still request triangulation so faces reach the
    // exporter in the shape the OBJ exporter walks.
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcess_Triangulate | aiProcess_JoinIdenticalVertices,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Now drive the imported scene into the OBJ exporter (H2). The OBJ
    // exporter trusts aiFace.mIndices to be valid indices into the vertex
    // array, the same unchecked-index assumption as FBXExporter::WriteObjects.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
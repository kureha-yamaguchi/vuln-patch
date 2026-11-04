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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Import the raw fuzz bytes the same way the reference harness does:
    // feed (data, size) directly to ReadFileFromMemory with no re-encoding
    // and no length prefix. The PoC is an LWO file ("LWMO...") and we want
    // the resulting scene (with its possibly over-range face indices) to
    // reach the OBJ exporter untouched.
    //
    // We deliberately request NO post-processing (0) instead of
    // aiProcessPreset_TargetRealtime_Quality: the full quality preset runs
    // import-side steps (SplitLargeMeshes, etc.) that contain *unrelated*
    // defects which crash before any exporter runs. Skipping them lets the
    // malformed scene survive into the exporter, which is the region we are
    // actually probing (ObjExporter indexing vertex arrays by face indices).
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        0 /* no post-processing: preserve raw face indices, avoid import-side siblings */,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // H2: drive the imported scene into Assimp::ExportSceneObj.
    //
    // ObjExporter walks the same aiMesh faces and indexes the vertex arrays
    // through aiFace::mIndices, making the identical "face index is a valid
    // vertex index" assumption as FBXExporter::WriteObjects. If the LWO
    // importer produced a mesh whose faces reference vertices beyond
    // mNumVertices, this export path dereferences out of bounds just like
    // the original crash site, but in a sibling exporter the FBX fix never
    // touched.
    //
    // ExportToBlob routes through Exporter::Export -> ExportSceneObj on an
    // in-memory IOSystem, so no temp files are created and the library owns
    // all buffers.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
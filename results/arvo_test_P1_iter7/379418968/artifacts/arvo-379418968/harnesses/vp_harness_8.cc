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

    // Keep the reference harness's byte-to-API mapping for the main input:
    // feed (data, size) straight to ReadFileFromMemory with no length prefix,
    // no re-encoding. The only change from the reference harness is the
    // post-processing flag set: we pass 0 so that the imported scene is NOT
    // mangled / crashed by the unrelated SplitLargeMeshes post-processing step
    // (an import-side defect in a different subsystem). This lets the malformed
    // scene (faces with over-range vertex indices) survive import intact and
    // reach the OBJ exporter, which is the H2 sibling site we are probing.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, size, 0, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Drive the same imported (malformed) scene into the OBJ exporter.
    // ObjExporter walks aiMesh faces and indexes vertex arrays by mIndices;
    // it trusts that each face index is a valid vertex index -- the same
    // root-cause assumption as FBXExporter::WriteObjects. Over-range face
    // indices in the imported scene will overflow the vertex array here too.
    //
    // ExportToBlob writes to an in-memory blob (no temp files), keeping the
    // harness fast and leaving ownership entirely with the library.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
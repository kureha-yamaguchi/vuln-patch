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

    // Keep the reference harness byte-to-API mapping EXACTLY:
    // feed (data, size) verbatim to ReadFileFromMemory with the same
    // post-process flags, so the recorded PoC still builds the same
    // malformed scene (faces with over-range vertex indices).
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // H2: drive the SAME imported scene (with over-range face indices)
    // into the OBJ exporter. ObjExporter walks aiMesh faces and indexes
    // vertex arrays by mIndices, making the same 'face index is a valid
    // vertex index' trust assumption as FBXExporter::WriteObjects.
    //
    // ExportToBlob uses an in-memory IOSystem, so no temp files.
    Exporter exporter;
    try {
        exporter.ExportToBlob(sc, "obj");
    } catch (...) {
        // DeadlyExportError / other export exceptions are expected for
        // malformed scenes; swallow them. A real memory-safety bug trips
        // the sanitizer before we ever get here.
    }

    // Also take the direct anchor (fbx) so mutations that keep the LWO
    // dialect still reach the originally-reported WriteObjects site via
    // its sibling export path, giving the fuzzer two routes to grow.
    try {
        Exporter exporter2;
        exporter2.ExportToBlob(sc, "fbx");
    } catch (...) {
    }

    return 0;
}
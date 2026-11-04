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

    // Import the raw bytes exactly as the reference harness does: feed (data,size)
    // directly to ReadFileFromMemory with no length prefix, no re-encoding.
    // We deliberately use NO post-processing (flags == 0) so that:
    //   1) the LWO importer's raw output (including over-range face indices)
    //      survives untouched and reaches the exporter -- i.e. the root-cause
    //      scene is preserved, not sanitised by aiProcess_ValidateDataStructure;
    //   2) we avoid the unrelated SplitLargeMeshes post-processing SEGV that the
    //      reference harness's aiProcessPreset_TargetRealtime_Quality triggers
    //      during import, which is a different subsystem defect.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, 0 /* no post-processing */, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // H2: drive the SAME imported (malformed) scene through the OBJ exporter.
    // ObjExporter walks aiMesh faces and indexes vertex arrays by mIndices,
    // making the same "face index is a valid vertex index" assumption as the
    // FBX exporter's WriteObjects. Over-range mIndices read out of bounds here
    // too. Export to an in-memory blob so we never touch the filesystem.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
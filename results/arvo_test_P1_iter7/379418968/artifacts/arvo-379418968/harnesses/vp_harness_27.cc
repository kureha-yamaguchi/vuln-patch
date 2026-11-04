#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    // Match the reference harness's import exactly so the recorded PoC
    // bytes map to the API the same way (same flags, same nullptr hint,
    // same (data, dataSize) with no prefix / re-encoding). This is what
    // keeps the PoC a valid seed and produces the same over-range
    // face-index scene that the FBX/OBJ exporters trust blindly.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, dataSize,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Guard against the unrelated import-side post-processing SEGV
    // (SplitLargeMeshes UpdateNode null-root). If the scene has no root
    // node the exporter would be driven through degenerate state that is
    // not the root cause we target, so bail.
    if (sc->mRootNode == nullptr) {
        return 0;
    }

    // H2: drive the SAME over-range-index scene through the OBJ exporter.
    // ObjExporter walks the same aiMesh faces and indexes vertex arrays by
    // aiFace::mIndices, making the identical "face index is a valid vertex
    // index" assumption as FBXExporter::WriteObjects. This is a distinct,
    // untouched sibling site.
    Exporter exporter;

    // Primary sibling route: OBJ export mode, same imported scene.
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
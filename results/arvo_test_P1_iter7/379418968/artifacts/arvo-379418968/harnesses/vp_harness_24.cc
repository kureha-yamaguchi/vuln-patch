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

    // Import the raw fuzz bytes exactly as the reference harness does:
    // same (data, size), no length prefix, no re-encoding.
    //
    // Use flags == 0 (no post-processing) on purpose:
    //   - avoids the unrelated SplitLargeMeshes / post-process SEGVs that
    //     fire during ApplyPostProcessing on a malformed scene;
    //   - leaves aiFace.mIndices verbatim (post-processing such as
    //     JoinIdenticalVertices / Triangulate would otherwise rewrite them),
    //     so the over-range face indices survive into the exporter where the
    //     unchecked vertex_indices[f.mIndices[...]] read lives.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        0 /* no post-processing */,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // The imported scene carries possibly over-range face index references
    // (aiFace.mIndices entries >= mNumVertices). Drive that same scene through
    // multiple exporters, each of which trusts face indices to be in range
    // while walking mesh faces and indexing vertex arrays.

    Exporter exporter;

    // H2 (this harness): OBJ export. ObjExporter walks the same aiMesh faces
    // and indexes vertex arrays by mIndices -- same 'face index valid'
    // assumption as FBXExporter::WriteObjects, a sibling untouched by the fix.
    exporter.ExportToBlob(sc, "obj");

    // Anchor: also run the original FBX binary path on the identical scene so
    // the recorded PoC seed still reaches the crash frame
    // (FBXExporter::WriteObjects) it was shaped for. This keeps the PoC a
    // valid seed while the OBJ call above opens the sibling route.
    {
        Exporter fbxExporter;
        fbxExporter.ExportToBlob(sc, "fbx");
    }

    return 0;
}
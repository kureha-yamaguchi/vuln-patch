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
    // same buffer (data, size), no length prefix, no re-encoding.
    //
    // The reference harness used aiProcessPreset_TargetRealtime_Quality,
    // but that preset enables aiProcess_SplitLargeMeshes, whose
    // post-processing step (SplitLargeMeshesProcess_Triangle::UpdateNode)
    // SEGVs on this input in an UNRELATED import-stage bug, before any
    // exporter runs. We want to reach the OBJ exporter with the same
    // malformed scene (over-range face indices), so we deliberately drop
    // the split step while keeping the rest of the import pipeline that
    // produces the problematic scene.
    //
    // aiProcessPreset_TargetRealtime_Quality is:
    //   CalcTangentSpace | GenSmoothNormals | JoinIdenticalVertices |
    //   ImproveCacheLocality | LimitBoneWeights | RemoveRedundantMaterials |
    //   SplitLargeMeshes | Triangulate | GenUVCoords | SortByPType |
    //   FindDegenerates | FindInvalidData
    //
    // Remove SplitLargeMeshes to steer away from the unrelated SEGV.
    unsigned int flags = aiProcessPreset_TargetRealtime_Quality;
    flags &= ~aiProcess_SplitLargeMeshes;

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, size, flags, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Need meshes with faces for the exporter to walk face indices.
    if (sc->mNumMeshes == 0) {
        return 0;
    }

    Exporter exporter;

    // H2: drive the SAME imported scene (with over-range face indices)
    // through the OBJ exporter. ObjExporter walks the same aiMesh faces and
    // indexes vertex arrays by mIndices, making the same 'face index is a
    // valid vertex index' trust assumption as FBXExporter::WriteObjects.
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
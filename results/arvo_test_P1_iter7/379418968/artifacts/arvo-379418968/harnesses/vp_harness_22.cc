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

    // Import the fuzz bytes EXACTLY as the reference harness does.
    // Same call, same postprocessing preset, same (no) hint -> keeps the
    // recorded PoC a valid seed and produces the same malformed scene
    // (faces whose mIndices reference out-of-range vertices).
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Guard: only drive exporters when there is actual mesh/face data,
    // so the exploration stays inside the exporter's face-index logic
    // (the root-cause region) rather than empty-scene no-ops.
    bool hasFaces = false;
    if (sc->mMeshes != nullptr) {
        for (unsigned int mi = 0; mi < sc->mNumMeshes; ++mi) {
            const aiMesh *m = sc->mMeshes[mi];
            if (m != nullptr && m->mNumFaces > 0 && m->mFaces != nullptr) {
                hasFaces = true;
                break;
            }
        }
    }
    if (!hasFaces) {
        return 0;
    }

    // ---- H2: OBJ export path (sibling of the FBX WriteObjects overflow) ----
    // ObjExporter walks the same aiMesh faces and indexes vertex arrays by
    // mIndices; it trusts face-index validity the same way WriteObjects does.
    // Drive the same malformed scene through it.
    {
        Exporter exporter;
        try {
            exporter.ExportToBlob(sc, "obj");
        } catch (...) {
            // DeadlyExportError etc. are normal rejections; not our bug.
        }
    }

    // ---- Anchor: FBX export path (the recorded crash site) ----
    // Exporting the same scene to FBX re-enters WriteObjects. This keeps the
    // recorded PoC triggering on the vulnerable build (so the harness is
    // anchored), while the obj call above opens the H2 route for mutations.
    {
        Exporter exporter;
        try {
            exporter.ExportToBlob(sc, "fbx");
        } catch (...) {
        }
    }

    return 0;
}
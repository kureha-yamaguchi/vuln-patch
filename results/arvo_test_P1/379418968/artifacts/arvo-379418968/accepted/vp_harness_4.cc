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

// Oracle: the invariant WriteObjects() relies on but never checks.
// In WriteObjects(), polygon_data.push_back(vertex_indices[f.mIndices[pvi]])
// indexes vertex_indices (sized m->mNumVertices) with face index values.
// Any correct scene must satisfy: every face index < mesh vertex count,
// and face.mNumIndices >= 1 (otherwise mNumIndices-1 underflows to a huge
// loop bound). A violation here is exactly the root cause of the crash.
static void check_scene_mesh_invariants(const aiScene *sc) {
    if (sc == nullptr) {
        return;
    }
    for (unsigned int mi = 0; mi < sc->mNumMeshes; ++mi) {
        const aiMesh *m = sc->mMeshes[mi];
        if (m == nullptr) {
            continue;
        }
        const unsigned int nv = m->mNumVertices;
        for (unsigned int fi = 0; fi < m->mNumFaces; ++fi) {
            const aiFace &f = m->mFaces[fi];
            if (f.mNumIndices == 0) {
                // WriteObjects would compute mNumIndices-1 == huge and loop OOB.
                fprintf(stderr,
                    "[oracle:empty-face] mesh %u face %u has 0 indices\n",
                    mi, fi);
                std::abort();
            }
            if (f.mNumIndices > 0 && f.mIndices == nullptr) {
                fprintf(stderr,
                    "[oracle:null-indices] mesh %u face %u nIndices=%u but null ptr\n",
                    mi, fi, f.mNumIndices);
                std::abort();
            }
            for (unsigned int pvi = 0; pvi < f.mNumIndices; ++pvi) {
                if (f.mIndices[pvi] >= nv) {
                    fprintf(stderr,
                        "[oracle:oob-index] mesh %u face %u idx[%u]=%u >= nVerts=%u\n",
                        mi, fi, pvi, f.mIndices[pvi], nv);
                    std::abort();
                }
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Same bytes-to-API mapping as the reference harness: raw buffer in memory.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // ORACLE: validate the invariant WriteObjects() assumes, on the real
    // imported scene, BEFORE driving the export. On a fixed build the export
    // path would be hardened, but a scene that violates this invariant still
    // exposes the gap the fix must close. Running this first lets the oracle
    // flag the root cause independently of ASAN's symptom.
    check_scene_mesh_invariants(sc);

    // NEW ROUTE 1: explicit Export() to a writable path via the default
    // IOSystem, using the ASCII FBX exporter id ("fbxa"). This routes
    // ExportSceneFBX -> FBXExporter::ExportAscii -> WriteAllNodes ->
    // WriteObjects, a sibling entry into the region that the ExportToBlob/
    // binary path does not walk (ExportAscii calls WriteAsciiSectionHeader
    // and its own StreamWriter setup).
    Exporter exporter;
    exporter.Export(sc, "fbxa", "/dev/null");

    // NEW ROUTE 2: also exercise the binary file export via Export() to a
    // path (distinct from ExportToBlob's blob-backed IOSystem), so the same
    // parsed state is driven through WriteObjects a second way.
    exporter.Export(sc, "fbx", "/dev/null");

    aiDetachLogStream(&stream);
    return 0;
}
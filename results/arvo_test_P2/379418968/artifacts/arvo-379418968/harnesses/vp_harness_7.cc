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

// Oracle: for every mesh, each face index must be within mNumVertices.
// WriteObjects indexes vertex_indices[f.mIndices[...]] with no bounds
// check; if the validated scene still contains an out-of-range face
// index, that is exactly the sibling condition the exporter trusts.
static void check_mesh_indices(const aiScene *sc) {
    if (sc == nullptr) return;
    for (unsigned int mi = 0; mi < sc->mNumMeshes; ++mi) {
        const aiMesh *m = sc->mMeshes[mi];
        if (m == nullptr) continue;
        for (unsigned int fi = 0; fi < m->mNumFaces; ++fi) {
            const aiFace &f = m->mFaces[fi];
            for (unsigned int pvi = 0; pvi < f.mNumIndices; ++pvi) {
                if (f.mIndices == nullptr) continue;
                if (f.mIndices[pvi] >= m->mNumVertices) {
                    fprintf(stderr,
                        "[oracle:fbx_face_index_oob] mesh %u face %u idx %u >= numVerts %u\n",
                        mi, fi, f.mIndices[pvi], m->mNumVertices);
                    std::abort();
                }
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    // Same bytes-to-API mapping as the reference harness: feed (data,size)
    // straight into ReadFileFromMemory with no re-encoding, so the recorded
    // PoC remains a valid seed. Use validation so we exercise the post-fix path.
    unsigned int flags = aiProcessPreset_TargetRealtime_Quality | aiProcess_ValidateDataStructure;
    const aiScene *sc = importer.ReadFileFromMemory(data, size, flags, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Metamorphic / invariant oracle run BEFORE the anchored export call,
    // so on a fixed build (where the known crash is gone) this still runs
    // and catches a fix that only suppressed the symptom.
    check_mesh_indices(sc);

    Exporter exporter;

    // NEW ROUTE: drive the SAME parsed scene through the ASCII FBX exporter
    // (format id "fbxa"), which reaches WriteObjects via ExportAscii ->
    // WriteAsciiSectionHeader -- a sibling entry path into the region that
    // the binary "fbx" path (already covered) never walks.
    exporter.Export(sc, "fbxa", "out.fbx", aiProcess_ValidateDataStructure, nullptr);

    // Then also exercise the binary path, but through Export() with an
    // explicit file name / preprocessing argument rather than ExportToBlob,
    // giving a different call sequence into the same region.
    exporter.Export(sc, "fbx", "out_bin.fbx", 0, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}
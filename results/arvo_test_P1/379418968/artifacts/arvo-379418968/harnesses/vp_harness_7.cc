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

// Oracle: WriteObjects() indexes vertex_indices[f.mIndices[pvi]] where
// vertex_indices has exactly m->mNumVertices entries. The exporter assumes
// every face index is < mNumVertices. Any correct mesh satisfies this; a mesh
// that violates it is what drives the heap-buffer-overflow. We report the
// disagreement explicitly so a fix that merely suppresses the crash symptom
// (without validating indices) is still caught.
static void check_face_index_invariant(const aiScene *sc) {
    if (sc == nullptr || sc->mMeshes == nullptr) {
        return;
    }
    for (unsigned int mi = 0; mi < sc->mNumMeshes; ++mi) {
        const aiMesh *m = sc->mMeshes[mi];
        if (m == nullptr) {
            continue;
        }
        const unsigned int nv = m->mNumVertices;
        if (m->mFaces == nullptr) {
            continue;
        }
        for (unsigned int fi = 0; fi < m->mNumFaces; ++fi) {
            const aiFace &f = m->mFaces[fi];
            if (f.mIndices == nullptr) {
                continue;
            }
            for (unsigned int pvi = 0; pvi < f.mNumIndices; ++pvi) {
                if (f.mIndices[pvi] >= nv) {
                    fprintf(stderr,
                        "[oracle:fbx-face-index-oob] mesh %u face %u index %u "
                        "= %u >= mNumVertices %u\n",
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

    // Keep the reference harness's bytes->API mapping intact so the recorded
    // PoC remains a valid seed: feed (data, size) straight to the importer.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Oracle check before export: a correct scene never has out-of-range face
    // indices relative to its own mesh vertex count. On the vulnerable build
    // this fires on the PoC's malformed mesh; on a build that truly fixes the
    // root cause (by validating/clamping indices) the scene would be rejected
    // or sanitized at import and this check would stay silent.
    check_face_index_invariant(sc);

    // Open a DIFFERENT route into WriteObjects/WriteAllNodes than the accepted
    // set: the ASCII export path (ExportAscii -> WriteAllNodes -> WriteObjects),
    // which exercises the non-binary branches (WriteAsciiSectionHeader and the
    // ascii formatting in every Write* helper) that the binary "fbx" path never
    // touches. "fbxa" is the registered ASCII FBX exporter format id.
    Exporter exporter;
    const aiExportDataBlob *blob =
        exporter.ExportToBlob(sc, "fbxa");
    (void)blob;

    aiDetachLogStream(&stream);
    return 0;
}
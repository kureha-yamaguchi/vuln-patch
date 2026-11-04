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

// Oracle: the invariant WriteObjects() silently relies on is that every
// face index is < mNumVertices (so vertex_indices[idx] is in-bounds).
// WriteObjects never checks this; the sanitizer only sees a generic
// heap-buffer-overflow. Report the precise relation violation instead,
// so a fix that merely moves memory around but still leaves bad indices
// reachable is still caught.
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
                        "[oracle:fbx-face-index-oob] mesh=%u face=%u pvi=%u "
                        "index=%u numVertices=%u\n",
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

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Run the invariant oracle before touching the exporter: if the parsed
    // scene already carries out-of-range face indices, that is the sibling
    // condition WriteObjects() will later dereference unchecked.
    check_face_index_invariant(sc);

    // New route into the region: use the ASCII FBX exporter
    // (ExportAscii -> WriteAllNodes -> WriteObjects) via the "fbxa"
    // format id, rather than the binary "fbx" path the known crash used.
    Exporter exporter;
    const aiExportDataBlob *blob = exporter.ExportToBlob(sc, "fbxa");
    (void)blob;

    aiDetachLogStream(&stream);
    return 0;
}
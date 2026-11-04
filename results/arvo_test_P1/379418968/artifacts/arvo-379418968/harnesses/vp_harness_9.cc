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

// Oracle: the root cause is WriteObjects() dereferencing
//   vertex_indices[f.mIndices[pvi]]
// where vertex_indices has size == mNumVertices, but face indices are
// never validated against mNumVertices. Any correct exporter / importer
// chain must guarantee face indices are in-bounds. Report violations so
// that even on a build that merely suppressed the ASan symptom we still
// surface the underlying out-of-range relationship.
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
            if (f.mNumIndices == 0 || f.mIndices == nullptr) {
                continue;
            }
            for (unsigned int pvi = 0; pvi < f.mNumIndices; ++pvi) {
                if (f.mIndices[pvi] >= nv) {
                    fprintf(stderr,
                        "[oracle:fbx-face-index-oob] mesh=%u face=%u "
                        "idx=%u >= numVertices=%u\n",
                        mi, fi, f.mIndices[pvi], nv);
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

    // Run the invariant oracle BEFORE exporting. If face indices are
    // already out of range relative to mNumVertices, that is the exact
    // precondition WriteObjects() fails to guard. Reporting it here gives
    // evidence independent of whether the ASan symptom was patched.
    check_face_index_invariant(sc);

    // NEW ROUTE: drive the parsed scene through the ASCII FBX exporter
    // (format id "fbxa" -> FBXExporter::ExportAscii -> WriteAllNodes ->
    //  WriteObjects), which no accepted harness exercises. The binary
    // "fbx" path is already covered; the ASCII path reaches WriteObjects
    // via a different ExportBinary-vs-ExportAscii branch and hits
    // WriteAsciiSectionHeader along the way.
    {
        Exporter exporter;
        const aiExportDataBlob *blob =
            exporter.ExportToBlob(sc, "fbxa");
        (void)blob;
    }

    aiDetachLogStream(&stream);
    return 0;
}
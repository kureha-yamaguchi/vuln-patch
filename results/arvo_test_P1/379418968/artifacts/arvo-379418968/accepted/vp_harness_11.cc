#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// Oracle: any correct FBX exporter will dereference vertex_indices[f.mIndices[k]],
// where vertex_indices is sized to m->mNumVertices. The root cause of the known
// crash is a face index that exceeds the vertex count. We independently verify
// this invariant on the parsed scene and report a sibling of the root cause when
// an out-of-range face index exists but the exporter nonetheless proceeds.
static void check_face_index_invariant(const aiScene *sc) {
    if (sc == nullptr || sc->mMeshes == nullptr) {
        return;
    }
    for (unsigned int mi = 0; mi < sc->mNumMeshes; ++mi) {
        const aiMesh *m = sc->mMeshes[mi];
        if (m == nullptr || m->mFaces == nullptr) {
            continue;
        }
        const unsigned int nv = m->mNumVertices;
        for (unsigned int fi = 0; fi < m->mNumFaces; ++fi) {
            const aiFace &f = m->mFaces[fi];
            if (f.mIndices == nullptr) {
                continue;
            }
            for (unsigned int k = 0; k < f.mNumIndices; ++k) {
                if (f.mIndices[k] >= nv) {
                    // This is exactly the condition that makes WriteObjects()
                    // read past vertex_indices (sized nv). Report it as the
                    // root-cause oracle: a mesh the exporter will walk off.
                    fprintf(stderr,
                        "[oracle:fbx-face-oob] mesh=%u face=%u idx[%u]=%u >= numVertices=%u\n",
                        mi, fi, k, f.mIndices[k], nv);
                    // Do not abort before exercising the new route; we want the
                    // ASCII export path to run on the fixed build too. Flag and
                    // continue so the exporter call below is what decides.
                }
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Anchor: same bytes-to-API mapping as the reference harness so the recorded
    // PoC remains a valid seed.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Metamorphic / invariant oracle over the parsed scene (real library data).
    check_face_index_invariant(sc);

    // NEW ROUTE: drive the same parsed scene through the ASCII FBX exporter
    // (format id "fbxa"), which reaches WriteAllNodes()->WriteObjects() via
    // FBXExporter::ExportAscii / WriteAsciiSectionHeader rather than through
    // ExportBinary(). This is a different public entry-point/option path into
    // the same crash region.
    {
        Exporter exporter;
        // Use Export() with an explicit path + preprocessing flags and the
        // ASCII FBX exporter, a call sequence no accepted harness uses.
        exporter.Export(sc, "fbxa", "out.fbx",
                        aiProcess_ValidateDataStructure, nullptr);
    }

    // Also exercise the ASCII blob route as a second distinct option path.
    {
        Exporter exporter2;
        const aiExportDataBlob *blob = exporter2.ExportToBlob(sc, "fbxa");
        (void)blob;
    }

    aiDetachLogStream(&stream);
    return 0;
}
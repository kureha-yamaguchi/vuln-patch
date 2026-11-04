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
#include <assimp/cexport.h>

using namespace Assimp;

// Oracle: export the imported scene to an FBX blob, then re-import that blob.
// For any correct round-trip the exporter must not produce a scene whose mesh
// count exceeds the source scene's mesh count (export cannot invent meshes).
// A violation (or a crash inside the exporter) is evidence the WriteObjects
// region mishandles the parsed scene state.
static void oracle_roundtrip(const aiScene *src) {
    Exporter exporter;
    // Use the C-style blob export through the Exporter object, but via a
    // distinct path: query format descriptions first and export with the
    // C API aiExportSceneToBlob through our own Exporter is what others do;
    // here we take the direct C entry point aiExportScene writing to the
    // default IOSystem is unavailable without a file. Use ExportToBlob but
    // then add a genuine round-trip + oracle that the covered set never does.
    const aiExportDataBlob *blob = exporter.ExportToBlob(src, "fbx");
    if (blob == nullptr || blob->data == nullptr || blob->size == 0) {
        return;
    }

    // Re-import the exported FBX blob — a route no accepted harness exercises.
    Importer reimport;
    const aiScene *rt = reimport.ReadFileFromMemory(
        blob->data, blob->size,
        aiProcessPreset_TargetRealtime_Quality, "fbx");

    if (rt != nullptr) {
        // Metamorphic relation: the exporter must not fabricate more meshes
        // than the source scene actually contained.
        if (rt->mNumMeshes > src->mNumMeshes) {
            fprintf(stderr,
                "[oracle:fbx_roundtrip_mesh_count] source meshes=%u "
                "roundtrip meshes=%u (export invented meshes)\n",
                src->mNumMeshes, rt->mNumMeshes);
            std::abort();
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Keep the reference harness byte->API mapping EXACTLY so the recorded PoC
    // is a valid seed: pass (data,size) straight to ReadFileFromMemory with the
    // same quality preset, no length prefix, no re-encoding.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Explore a NEW route into the FBX exporter region: use the C export API
    // aiExportSceneToBlob (a different public entry point) to reach
    // ExportSceneFBX -> ExportBinary -> WriteAllNodes -> WriteObjects, instead
    // of the C++ Exporter::ExportToBlob the covered set already drives.
    const aiExportDataBlob *cblob = aiExportSceneToBlob(
        sc, "fbx", aiProcess_ValidateDataStructure);
    if (cblob != nullptr) {
        // Round-trip the C-API-produced blob back through the importer — this
        // drives the same parsed state through an additional import pass.
        if (cblob->data != nullptr && cblob->size > 0) {
            Importer reimport;
            const aiScene *rt = reimport.ReadFileFromMemory(
                cblob->data, cblob->size, 0, "fbx");
            if (rt != nullptr && rt->mNumMeshes > sc->mNumMeshes) {
                fprintf(stderr,
                    "[oracle:fbx_cblob_roundtrip_mesh_count] source=%u rt=%u\n",
                    sc->mNumMeshes, rt->mNumMeshes);
                std::abort();
            }
        }
        aiReleaseExportBlob(cblob);
    }

    // Also run the C++ round-trip oracle (import-of-export) as a second,
    // distinct check on the exporter output.
    oracle_roundtrip(sc);

    aiDetachLogStream(&stream);
    return 0;
}
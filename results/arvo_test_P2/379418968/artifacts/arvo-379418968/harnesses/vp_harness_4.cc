#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Same bytes-to-API mapping as the reference harness.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, dataSize,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Route 1 (new): ASCII FBX exporter ("fbxa" -> ExportAscii ->
    // WriteAsciiSectionHeader -> WriteAllNodes -> WriteObjects) with the
    // non-joining vertex branch of WriteObjects selected via export properties.
    {
        ExportProperties props;
        props.SetPropertyBool("bJoinIdenticalVertices", false);
        Exporter exporter;
        const aiExportDataBlob *blob = exporter.ExportToBlob(sc, "fbxa", 0u, &props);
        if (blob != nullptr && blob->data != nullptr && blob->size == 0) {
            fprintf(stderr, "[oracle:fbxa-empty] ascii fbx blob has data but zero size\n");
            std::abort();
        }
    }

    // Route 2 (new): binary FBX via the C export API, which goes through
    // aiExportSceneToBlob -> Exporter::ExportToBlob -> ExportSceneFBX.
    {
        const aiExportDataBlob *cblob = aiExportSceneToBlob(sc, "fbx", 0u);
        if (cblob != nullptr) {
            static const char kMagic[] = "Kaydara FBX Binary";
            const size_t mlen = sizeof(kMagic) - 1;
            if (cblob->data != nullptr && cblob->size >= mlen &&
                std::memcmp(cblob->data, kMagic, mlen) != 0) {
                fprintf(stderr, "[oracle:fbx-magic] binary fbx blob lacks Kaydara header\n");
                std::abort();
            }
            aiReleaseExportBlob(cblob);
        }
    }

    // Route 3: binary FBX with explicit joined-vertex property.
    {
        ExportProperties props;
        props.SetPropertyBool("bJoinIdenticalVertices", true);
        Exporter exporter;
        exporter.ExportToBlob(sc, "fbx", 0u, &props);
    }

    aiDetachLogStream(&stream);
    return 0;
}
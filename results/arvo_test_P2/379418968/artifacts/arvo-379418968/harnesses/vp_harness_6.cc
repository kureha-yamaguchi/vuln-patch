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
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    // Keep the PoC bytes-to-API mapping identical to the reference harness.
    const aiScene *sc = importer.ReadFileFromMemory(data, size,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // NEW ROUTE: drive the same parsed scene into the ASCII FBX exporter path
    // (ExportBinary vs ExportAscii -> WriteAsciiSectionHeader), before the
    // anchored binary export that reproduces the known crash.
    Exporter exporter;

    // Try several export format ids using the public Export()/ExportToBlob API.
    // The "fbxa" id selects ASCII FBX export, exercising WriteAsciiSectionHeader
    // and the ascii branch of WriteAllNodes/WriteObjects -- a route the binary
    // crash path did not harden.
    const aiExportDataBlob *asciiBlob = exporter.ExportToBlob(sc, "fbxa");
    (void)asciiBlob;

    // Also exercise the collada and obj exporters to vary the route into the
    // shared scene-walking helpers, driving the same input deeper.
    const aiExportDataBlob *objBlob = exporter.ExportToBlob(sc, "obj");
    (void)objBlob;

    // Finally, the anchored binary FBX export (the known crash site). On the
    // fixed build this returns normally and the ascii route above has already
    // been explored.
    const aiExportDataBlob *binBlob = exporter.ExportToBlob(sc, "fbx");
    (void)binBlob;

    aiDetachLogStream(&stream);
    return 0;
}
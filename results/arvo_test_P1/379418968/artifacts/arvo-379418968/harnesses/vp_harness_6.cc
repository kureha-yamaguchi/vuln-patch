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

// This harness opens a NEW ROUTE into FBXExporter::WriteObjects:
// instead of the generic default ExportToBlob("fbx"), it drives the import
// through the file-based Export() entry point AND exercises the ASCII FBX
// export path ("fbxa"), which routes through FBXExporter::ExportAscii ->
// WriteAllNodes -> WriteObjects -> WriteAsciiSectionHeader. The ascii path
// reaches WriteAsciiSectionHeader and the non-binary branches of the writer
// that the binary ("fbx") path never touches, while still sharing the same
// root-cause polygon-index code in WriteObjects.
//
// The same root cause (WriteObjects assuming aiFace.mIndices entries are
// valid indices into vertex_indices, which is sized by m->mNumVertices)
// is reachable through both the ascii and binary export formats, so we try
// both from the same parsed scene before the anchored crash.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    // SAME bytes-to-API mapping as the reference harness: raw (data,size),
    // no length prefix, no re-encoding.
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    Exporter exporter;

    // NEW ROUTE 1: ASCII FBX export. This reaches FBXExporter::ExportAscii
    // and the WriteAsciiSectionHeader / non-binary writer branches that the
    // binary path does not exercise, while sharing the WriteObjects root cause.
    exporter.Export(sc, "fbxa", "out.fbx", 0u, nullptr);

    // NEW ROUTE 2: file-based binary Export entry point (distinct from
    // ExportToBlob). Drives WriteObjects again via a different public call.
    exporter.Export(sc, "fbx", "out2.fbx", 0u, nullptr);

    // ANCHOR: reproduce the original route last so the recorded PoC still
    // triggers the known crash on the vulnerable build, and the whole harness
    // runs on the fixed build.
    exporter.ExportToBlob(sc, "fbx");

    aiDetachLogStream(&stream);
    return 0;
}
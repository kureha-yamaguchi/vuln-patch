#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>

using namespace Assimp;

// H2: drive the imported (possibly malformed) scene through the OBJ exporter.
// Root cause under test: exporters trust that aiFace.mIndices[*] are valid
// indices into the per-mesh vertex arrays. ObjExporter walks the same faces
// and indexes vertex data by mIndices, making the same assumption as
// FBXExporter::WriteObjects. A scene with over-range face indices overflows.
//
// We keep the reference harness's byte-to-API mapping: the whole (data,size)
// buffer is handed verbatim to ReadFileFromMemory so the recorded LWO PoC
// parses exactly as it does for the reference target. We deliberately import
// WITHOUT post-processing flags so the import-stage SplitLargeMeshes /
// OpenDDL defects (unrelated subsystems) are not driven, leaving the export
// path as the thing under test.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    // Import the raw bytes exactly like the reference harness (same buffer,
    // same no-hint call), but with no post-processing so we do not trip the
    // unrelated import-stage crashes. The malformed face indices survive into
    // the scene untouched, which is precisely what we want to feed the
    // exporter.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        0 /* no post-processing: avoid SplitLargeMeshes/import-stage siblings */,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Need a scene the OBJ exporter will actually walk faces for.
    if (sc->mNumMeshes == 0 || sc->mMeshes == nullptr) {
        return 0;
    }

    // Drive H2: OBJ export. ObjExporter indexes vertex arrays by face
    // indices with the same unchecked-bounds assumption as the FBX exporter.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    // Explore a sibling export mode on the same parsed scene without
    // re-importing: STL and PLY exporters make the same trust assumption.
    // (These are cheap and keep per-input cost low.)
    exporter.ExportToBlob(sc, "stl");
    exporter.ExportToBlob(sc, "ply");

    return 0;
}
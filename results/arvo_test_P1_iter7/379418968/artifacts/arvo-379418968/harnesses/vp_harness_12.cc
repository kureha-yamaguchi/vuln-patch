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

// Reference harness uses aiProcessPreset_TargetRealtime_Quality, which includes
// aiProcess_SplitLargeMeshes. That step contains an unrelated null-deref bug
// (SplitLargeMeshesProcess_Triangle::UpdateNode) that fires during import,
// before any exporter runs. We strip exactly that one flag so the import still
// produces the same malformed scene (with over-range face indices) but does not
// detour into the unrelated crash. Everything else about the byte-to-API
// mapping stays identical to the reference harness.
static const unsigned int kProcessFlags =
    aiProcessPreset_TargetRealtime_Quality & ~aiProcess_SplitLargeMeshes;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Keep the reference harness's exact byte-to-API mapping for the PoC:
    // raw bytes go straight into ReadFileFromMemory, no prefix consumed,
    // no re-encoding, no length header.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, kProcessFlags, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // H2: drive the same imported (possibly malformed) scene into the OBJ
    // exporter. ObjExporter walks aiMesh faces and indexes vertex arrays by
    // aiFace::mIndices, making the same "face index is a valid vertex index"
    // assumption that FBXExporter::WriteObjects makes. A scene with over-range
    // face indices overflows identically here, on a sibling export path the
    // FBX fix never touched.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
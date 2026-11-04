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
    if (size == 0) {
        return 0;
    }

    // Import the raw fuzz bytes exactly as the reference harness does:
    // pass (data, size) straight to ReadFileFromMemory with no re-encoding
    // and no length prefix. We deliberately use 0 post-processing flags so
    // we avoid the unrelated SplitLargeMeshes post-processing SEGV that the
    // TargetRealtime_Quality preset triggers during import; the malformed
    // face-index scene that reaches WriteObjects / ObjExporter does not
    // depend on post-processing.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, size, 0, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // Sibling site H2: ObjExporter walks the same aiMesh faces and indexes
    // vertex arrays by aiFace::mIndices. A scene with over-range face index
    // references (the same root cause as the FBX WriteObjects crash) will
    // overflow here identically. Drive the imported scene straight into the
    // OBJ export path via the public Exporter API.
    Exporter exporter;
    exporter.ExportToBlob(sc, "obj");

    return 0;
}
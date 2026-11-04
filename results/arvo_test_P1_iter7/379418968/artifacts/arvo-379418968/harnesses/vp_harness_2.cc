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

// H2: same imported scene (raw fuzz bytes -> ReadFileFromMemory, exactly as the
// reference harness does), but routed into the OBJ exporter instead of FBX.
// The OBJ exporter walks aiMesh faces and indexes vertex data via
// aiFace::mIndices, sharing the "face index < mNumVertices" assumption.
//
// The SplitLargeMeshes post-processing step is excluded from the import flags:
// it has an unrelated null-deref in UpdateNode that fires before any exporter
// runs, and we only want crashes from the exporter-side unchecked indexing.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    if (data == nullptr || dataSize == 0) {
        return 0;
    }

    const unsigned int flags =
        static_cast<unsigned int>(aiProcessPreset_TargetRealtime_Quality) &
        ~static_cast<unsigned int>(aiProcess_SplitLargeMeshes);

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(data, dataSize, flags, nullptr);
    if (sc == nullptr) {
        return 0;
    }

    // Primary route for this harness: OBJ export (writes .obj + .mtl into the
    // in-memory blob IOSystem used by ExportToBlob).
    {
        Exporter exporter;
        exporter.ExportToBlob(sc, "obj");
    }

    // Sibling mode of the same exporter (no material library); same face walk.
    {
        Exporter exporter;
        exporter.ExportToBlob(sc, "objnomtl");
    }

    return 0;
}
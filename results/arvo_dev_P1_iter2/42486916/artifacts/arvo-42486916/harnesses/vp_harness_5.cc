#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// Open a distinct route into the OBJ/MTL parsing region:
//   - use the C API aiImportFileFromMemoryWithProperties with an explicit
//     "obj" hint and a property store (a public entry point not exercised by
//     the generic reference harness), which forces the ObjFileImporter path
//     directly instead of relying on content auto-detection.
//   - then run a metamorphic consistency check: auto-detect vs explicit hint
//     must agree on whether the file imports, for any correct implementation.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Route A: explicit "obj" hint through the property-store C entry point.
    // This forces the OBJ importer, driving the same bytes through
    // getMaterialLib -> ObjFileMtlImporter -> load -> getFloatValue when the
    // payload contains an "mtllib" directive referencing an embedded material.
    aiPropertyStore *props = aiCreatePropertyStore();
    const aiScene *scExplicit = nullptr;
    if (props) {
        scExplicit = aiImportFileFromMemoryWithProperties(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size),
            aiProcessPreset_TargetRealtime_Quality,
            "obj",
            props);
    }

    // Route B: auto-detect (nullptr hint) via the C++ Importer, the path the
    // original PoC used. Drive the same unmodified bytes so the PoC remains a
    // valid seed and still reproduces the anchored crash on the vulnerable
    // build.
    bool autoDetectedObj = false;
    {
        Importer importer;
        const aiScene *scAuto = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            nullptr);
        autoDetectedObj = (scAuto != nullptr);
    }

    bool explicitOk = (scExplicit != nullptr);

    // Metamorphic oracle: if auto-detection recognized and fully imported the
    // bytes as some format, the explicit "obj" hint must also be able to
    // produce a scene when the bytes are in fact OBJ. We only flag the case
    // where auto-detect succeeded as OBJ-compatible content (starts with a
    // plausible OBJ token) but the explicit OBJ importer failed on identical
    // bytes — that would indicate divergent handling of the same parse state.
    if (autoDetectedObj && !explicitOk) {
        // Heuristically confirm the content looks OBJ-ish to avoid false
        // positives from other auto-detected formats.
        bool looksObj = false;
        for (size_t i = 0; i + 6 <= size; ++i) {
            if (std::memcmp(data + i, "mtllib", 6) == 0 ||
                std::memcmp(data + i, "usemtl", 6) == 0) {
                looksObj = true;
                break;
            }
        }
        if (looksObj) {
            fprintf(stderr,
                "[oracle:obj-hint-divergence] auto-detect imported OBJ-like "
                "content but explicit \"obj\" hint failed on identical bytes\n");
            std::abort();
        }
    }

    if (scExplicit) {
        aiReleaseImport(scExplicit);
    }
    if (props) {
        aiReleasePropertyStore(props);
    }

    aiDetachLogStream(&stream);
    return 0;
}
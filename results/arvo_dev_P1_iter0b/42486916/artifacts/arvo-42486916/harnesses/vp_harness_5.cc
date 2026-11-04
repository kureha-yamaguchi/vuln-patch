#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>
#include <assimp/importerdesc.h>
#include <assimp/types.h>

// C API route-in that is NOT the one the existing fuzz target uses.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const aiPropertyStore *props);

using namespace Assimp;

// The PoC shape is: raw OBJ/MTL text bytes. The original path builds an OBJ in
// memory whose "mtllib" line forces fallback to <modelname>.mtl, and the MTL
// parser then walks a buffer whose contents are the SAME bytes. We preserve the
// bytes-to-API mapping (pass (data,size) straight through, no re-encoding, no
// length prefix) so the recorded 45-byte PoC remains a valid seed, but we route
// it through the C entry point aiImportFileFromMemoryWithProperties instead of
// Importer::ReadFileFromMemory, giving a distinct stack into the same region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // --- Pass A: the C route-in with the "obj" hint. Distinct entry path. ---
    // Force the OBJ importer specifically via the hint so parseFile ->
    // getMaterialLib -> ObjFileMtlImporter::load -> getFloatValue is reached.
    const aiScene *scA = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);
    bool okA = (scA != nullptr);
    std::string errA;
    {
        const char *e = aiGetErrorString();
        if (e) errA = e;
    }
    if (scA) {
        aiReleaseImport(scA);
    }

    // --- Pass B: the SAME bytes through the same C route-in a second time. ---
    // A correct, side-effect-free importer must be deterministic: identical
    // input bytes + identical hint + identical flags must produce the identical
    // success/failure outcome. ObjFileParser and ObjFileMtlImporter keep their
    // state in iterators (m_DataIt/m_DataItEnd); if any run-dependent global or
    // leftover state (e.g. a default material cached across imports, or an
    // iterator that was advanced past-the-end) changes the outcome, that is a
    // sibling defect of the same root cause (unchecked iterator/state handling)
    // that no sanitizer flags because it need not segfault.
    const aiScene *scB = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);
    bool okB = (scB != nullptr);
    if (scB) {
        aiReleaseImport(scB);
    }

    if (okA != okB) {
        fprintf(stderr,
                "[oracle:obj-import-determinism] same bytes/hint/flags gave "
                "different outcomes across runs: first=%s second=%s (errA=\"%s\")\n",
                okA ? "scene" : "null",
                okB ? "scene" : "null",
                errA.c_str());
        std::abort();
    }

    // --- Pass C: drive the SAME bytes via the C++ Importer with an explicit
    // obj hint, exercising a third call sequence into the region. The outcome
    // must agree with the C route-in; disagreement indicates a path-dependent
    // divergence in how the OBJ/MTL parser handles the buffer edge conditions. ---
    {
        Importer importer;
        const aiScene *scC = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, "obj");
        bool okC = (scC != nullptr);

        if (okC != okA) {
            fprintf(stderr,
                    "[oracle:obj-import-route-divergence] C route-in and C++ "
                    "route-in disagree on same input: c=%s cpp=%s\n",
                    okA ? "scene" : "null",
                    okC ? "scene" : "null");
            std::abort();
        }
        // importer owns scC; it is freed on destruction.
    }

    return 0;
}